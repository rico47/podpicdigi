"""Okno programu: wybór pliku, stan certyfikatu z karty, podpis."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import QObject, QRunnable, QSettings, Qt, QThreadPool, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

import podpis
from pkcs11 import TokenFlag

CO_ILE_SPRAWDZAC_KARTE = 3000  # ms
DNI_OSTRZEZENIA = 30
ZIELONY, POMARANCZOWY, CZERWONY = "#2e7d32", "#b45309", "#c62828"


def stan_certyfikatu(cert):
    """Zwraca (opis, kolor, czy można podpisywać)."""
    if cert.token.flags & TokenFlag.USER_PIN_LOCKED:
        return "PIN zablokowany, odblokuj kartę kodem PUK", CZERWONY, False
    teraz = datetime.now(timezone.utc)
    if teraz < cert.x509.not_valid_before:
        return "Jeszcze nieważny", CZERWONY, False
    if teraz > cert.x509.not_valid_after:
        return "Wygasł", CZERWONY, False
    if not cert.do_podpisu:
        return "W okresie ważności, ale nie służy do podpisu dokumentów", POMARANCZOWY, True
    dni = (cert.x509.not_valid_after - teraz).days
    if dni <= DNI_OSTRZEZENIA:
        return f"W okresie ważności, wygasa za {dni} dni", POMARANCZOWY, True
    return "W okresie ważności, gotowy do podpisu", ZIELONY, True


def odczytaj_nosniki(modul):
    """Szybki odczyt włożonych kart, bez sięgania po certyfikaty."""
    wynik = []
    for slot in podpis.wczytaj_modul(modul).get_slots(token_present=True):
        try:
            wynik.append((slot.slot_id, slot.get_token().serial))
        except podpis.pkcs11.PKCS11Error:
            continue  # kartę wyjęto w trakcie odczytu
    return wynik


def odczytaj_karte(modul):
    nosniki = odczytaj_nosniki(modul)
    return nosniki, podpis.certyfikaty(podpis.wczytaj_modul(modul))


class Sygnaly(QObject):
    gotowe = Signal(object)
    blad = Signal(str)


class Zadanie(QRunnable):
    """Praca z kartą poza wątkiem okna, żeby okno się nie zawieszało."""

    def __init__(self, funkcja, *args):
        super().__init__()
        self.funkcja, self.args = funkcja, args
        self.sygnaly = Sygnaly()
        self.setAutoDelete(False)

    def run(self):
        try:
            wynik = self.funkcja(*self.args)
        except podpis.BrakModulu:
            self.sygnaly.blad.emit(
                "Nie znaleziono biblioteki karty. Zainstaluj oprogramowanie dostawcy "
                "podpisu albo wskaż plik .so przyciskiem „Biblioteka karty…”."
            )
        except podpis.BLEDY as e:
            self.sygnaly.blad.emit(podpis.opis_bledu(e))
        except Exception as e:  # okno musi się odblokować także po nieznanym błędzie
            self.sygnaly.blad.emit(f"Nieoczekiwany błąd: {type(e).__name__}: {e}")
        else:
            self.sygnaly.gotowe.emit(wynik)


class Okno(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Podpis elektroniczny")
        self.setAcceptDrops(True)
        self.setMinimumWidth(560)

        self.ustawienia = QSettings("podpicdigi", "podpicdigi")
        self.modul = os.environ.get(podpis.ZMIENNA_MODULU) or self.ustawienia.value("modul")
        self.plik = None
        self.certyfikaty = []
        self.nosniki = None
        self.zadanie = None
        # Jeden wątek: biblioteki kart źle znoszą równoległe wywołania.
        self.watki = QThreadPool(self)
        self.watki.setMaxThreadCount(1)

        self.zbuduj()
        self.zegar = QTimer(self, interval=CO_ILE_SPRAWDZAC_KARTE)
        self.zegar.timeout.connect(self.sprawdz_karte)
        self.zegar.start()
        self.odswiez()

    def zbuduj(self):
        self.pole_pliku = QLineEdit(readOnly=True)
        self.pole_pliku.setPlaceholderText("Wybierz plik albo upuść go w tym oknie")
        self.przycisk_pliku = QPushButton("Wybierz plik…", clicked=self.wybierz_plik)
        self.rodzaj = QLabel()
        wiersz = QHBoxLayout()
        wiersz.addWidget(self.pole_pliku, 1)
        wiersz.addWidget(self.przycisk_pliku)
        grupa_pliku = QGroupBox("Dokument")
        uklad = QVBoxLayout(grupa_pliku)
        uklad.addLayout(wiersz)
        uklad.addWidget(self.rodzaj)

        self.stan = QLabel(wordWrap=True, textFormat=Qt.TextFormat.PlainText)
        self.stan.setMinimumHeight(3 * self.stan.fontMetrics().lineSpacing())
        self.stan.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.wybor = QComboBox()
        self.wybor.currentIndexChanged.connect(self.pokaz_certyfikat)
        self.pola = {}
        formularz = QFormLayout()
        formularz.addRow("Stan:", self.stan)
        formularz.addRow("Certyfikat:", self.wybor)
        for nazwa in ("Wystawca", "Ważny", "Numer seryjny", "Nośnik"):
            # Zwykły tekst: dane z certyfikatu nie mogą wstawić HTML-a do okna.
            pole = QLabel("–", wordWrap=True, textFormat=Qt.TextFormat.PlainText)
            pole.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.pola[nazwa] = pole
            formularz.addRow(f"{nazwa}:", pole)
        self.przycisk_odswiez = QPushButton("Odśwież", clicked=self.odswiez)
        self.przycisk_modulu = QPushButton("Biblioteka karty…", clicked=self.wybierz_modul)
        wiersz = QHBoxLayout()
        wiersz.addWidget(self.przycisk_odswiez)
        wiersz.addWidget(self.przycisk_modulu)
        wiersz.addStretch()
        grupa_certyfikatu = QGroupBox("Certyfikat na karcie")
        uklad = QVBoxLayout(grupa_certyfikatu)
        uklad.addLayout(formularz)
        uklad.addLayout(wiersz)

        self.przycisk_podpisu = QPushButton("Podpisz", clicked=self.podpisz)
        self.przycisk_podpisu.setDefault(True)
        self.przycisk_podpisu.setMinimumHeight(40)

        uklad = QVBoxLayout(self)
        uklad.addWidget(grupa_pliku)
        uklad.addWidget(grupa_certyfikatu)
        uklad.addStretch()
        uklad.addWidget(self.przycisk_podpisu)

    # --- zadania w tle ---

    def uruchom(self, po_sukcesie, po_bledzie, funkcja, *args):
        self.zadanie = Zadanie(funkcja, *args)

        def zakoncz(dalej):
            def obsluz(wynik):
                self.zadanie = None
                dalej(wynik)
                if self.zadanie is None:  # dalej() mogło już zacząć kolejny odczyt
                    self.ustaw_przyciski()

            return obsluz

        self.zadanie.sygnaly.gotowe.connect(zakoncz(po_sukcesie), Qt.ConnectionType.QueuedConnection)
        self.zadanie.sygnaly.blad.connect(zakoncz(po_bledzie), Qt.ConnectionType.QueuedConnection)
        self.watki.start(self.zadanie)

    def ustaw_przyciski(self, zajete=False):
        for w in (self.przycisk_pliku, self.przycisk_odswiez, self.przycisk_modulu, self.wybor):
            w.setEnabled(not zajete)
        cert = self.wybor.currentData()
        mozna = cert is not None and stan_certyfikatu(cert)[2]
        self.przycisk_podpisu.setEnabled(bool(not zajete and self.plik and mozna))

    # --- certyfikat ---

    def ustaw_stan(self, tekst, kolor=None):
        self.stan.setText(tekst)
        self.stan.setStyleSheet(f"font-weight: bold; color: {kolor};" if kolor else "")

    def sprawdz_karte(self):
        """Wykrywa włożenie i wyjęcie karty."""
        if self.zadanie or QApplication.activeModalWidget():
            return

        def porownaj(nosniki):
            if nosniki != self.nosniki:
                self.odswiez()

        self.uruchom(porownaj, self.brak_karty, odczytaj_nosniki, self.modul)

    def odswiez(self):
        if self.zadanie:
            # Trwa ciche sprawdzanie karty; ponów, gdy się skończy.
            QTimer.singleShot(200, self.odswiez)
            return
        self.ustaw_stan("Odczytuję kartę…")
        self.uruchom(self.pokaz_karte, self.brak_karty, odczytaj_karte, self.modul)
        self.ustaw_przyciski(zajete=True)

    def brak_karty(self, komunikat):
        self.nosniki = None
        self.wypelnij([])
        self.ustaw_stan(komunikat, CZERWONY)

    def pokaz_karte(self, wynik):
        self.nosniki, certyfikaty = wynik
        self.wypelnij(certyfikaty)
        if not certyfikaty:
            self.ustaw_stan(
                "Na karcie nie ma certyfikatu" if self.nosniki
                else "Nie wykryto karty. Włóż ją do czytnika",
                CZERWONY,
            )

    def wypelnij(self, certyfikaty):
        poprzedni = self.wybor.currentData()
        self.wybor.blockSignals(True)
        self.wybor.clear()
        for c in certyfikaty:
            self.wybor.addItem(c.wlasciciel, c)
        nr = next(
            (i for i, c in enumerate(certyfikaty)
             if poprzedni and c.x509.dump() == poprzedni.x509.dump()),
            None,
        )
        if nr is None:
            nr = next(
                (i for i, c in enumerate(certyfikaty) if c.do_podpisu and c.aktualny), 0
            )
        if certyfikaty:
            self.wybor.setCurrentIndex(nr)
        self.wybor.blockSignals(False)
        self.pokaz_certyfikat()

    def pokaz_certyfikat(self):
        cert = self.wybor.currentData()
        if cert is None:
            for pole in self.pola.values():
                pole.setText("–")
        else:
            x = cert.x509
            self.pola["Wystawca"].setText(podpis.nazwa(x.issuer))
            self.pola["Ważny"].setText(
                f"{x.not_valid_before:%Y-%m-%d} – {x.not_valid_after:%Y-%m-%d}"
            )
            self.pola["Numer seryjny"].setText(f"{x.serial_number:X}")
            self.pola["Nośnik"].setText(cert.token.label.strip())
            tekst, kolor, _ = stan_certyfikatu(cert)
            self.ustaw_stan(tekst, kolor)
        self.ustaw_przyciski()

    def wybierz_modul(self):
        sciezka, _ = QFileDialog.getOpenFileName(
            self, "Biblioteka PKCS#11 dostawcy podpisu", "/opt", "Biblioteki (*.so *.so.*)"
        )
        if sciezka:
            self.modul = sciezka
            self.ustawienia.setValue("modul", sciezka)
            self.odswiez()

    # --- plik ---

    def wybierz_plik(self):
        sciezka, _ = QFileDialog.getOpenFileName(
            self, "Plik do podpisu", str(self.plik.parent if self.plik else Path.home()),
            "Wszystkie pliki (*);;Dokumenty PDF (*.pdf)",
        )
        if sciezka:
            self.ustaw_plik(Path(sciezka))

    def ustaw_plik(self, plik):
        try:
            self.pdf = podpis.jest_pdf(plik)
        except OSError as e:
            QMessageBox.warning(self, "Nie można odczytać pliku", str(e))
            return
        self.plik = plik
        self.pole_pliku.setText(str(plik))
        self.rodzaj.setText(
            "Podpis znajdzie się wewnątrz pliku PDF (PAdES)" if self.pdf
            else "Podpis powstanie w osobnym pliku .p7s (CAdES)"
        )
        self.ustaw_przyciski()

    def dragEnterEvent(self, e):
        adresy = e.mimeData().urls()
        if (self.przycisk_pliku.isEnabled() and len(adresy) == 1
                and Path(adresy[0].toLocalFile()).is_file()):
            e.acceptProposedAction()

    def dropEvent(self, e):
        self.ustaw_plik(Path(e.mimeData().urls()[0].toLocalFile()))

    # --- podpis ---

    def zapytaj_o_pin(self, token):
        """Zwraca PIN, pusty tekst dla klawiatury czytnika albo None po anulowaniu."""
        if token.flags & TokenFlag.PROTECTED_AUTHENTICATION_PATH:
            return ""
        opis = f"PIN do „{token.label.strip()}”:"
        if token.flags & TokenFlag.USER_PIN_FINAL_TRY:
            opis = "UWAGA: to ostatnia próba przed zablokowaniem karty!\n\n" + opis
        pin, ok = QInputDialog.getText(self, "Podaj PIN", opis, QLineEdit.EchoMode.Password)
        return pin if ok and pin else None

    def podpisz(self):
        if self.zadanie:
            QTimer.singleShot(200, self.podpisz)
            return
        cert, plik, pdf = self.wybor.currentData(), self.plik, self.pdf
        if cert is None:
            return
        # Okno zapisu samo pyta o zgodę na nadpisanie istniejącego pliku.
        sciezka, _ = QFileDialog.getSaveFileName(
            self, "Zapisz podpis jako", str(podpis.domyslny_cel(plik, pdf)),
            "Dokument PDF (*.pdf)" if pdf else "Podpis (*.p7s)",
        )
        if not sciezka:
            return
        cel = Path(sciezka)
        if cel.exists() and cel.samefile(plik):
            QMessageBox.warning(self, "Wybierz inny plik", "Nie można nadpisać oryginału.")
            return
        pin = self.zapytaj_o_pin(cert.token)
        if pin is None:
            return
        self.ustaw_stan("Podpisuję…" if pin else "Potwierdź podpis na czytniku…")
        self.uruchom(
            lambda _: self.po_podpisie(cel),
            self.po_bledzie_podpisu,
            podpis.podpisz, plik, cel, cert, pdf, lambda _token: pin,
        )
        self.ustaw_przyciski(zajete=True)

    def po_podpisie(self, cel):
        self.pokaz_certyfikat()
        okno = QMessageBox(QMessageBox.Icon.Information, "Podpisano", "Dokument podpisany.",
                           QMessageBox.StandardButton.Ok, self)
        okno.setInformativeText(str(cel))
        folder = okno.addButton("Otwórz folder", QMessageBox.ButtonRole.ActionRole)
        okno.exec()
        if okno.clickedButton() is folder:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(cel.parent)))

    def po_bledzie_podpisu(self, komunikat):
        QMessageBox.critical(self, "Nie podpisano", komunikat)
        self.odswiez()  # po błędnym PIN-ie karta mogła zmienić stan (ostatnia próba, blokada)

    def closeEvent(self, e):
        self.zegar.stop()
        self.watki.waitForDone()
        super().closeEvent(e)


def main():
    podpis.wycisz_logi()
    app = QApplication(sys.argv)
    okno = Okno()
    okno.show()
    return app.exec()
