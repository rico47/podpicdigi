"""Podpis elektroniczny kartą kryptograficzną (PKCS#11): PAdES dla PDF, CAdES dla reszty.

    python main.py lista
    python main.py podpisz umowa.pdf
    python main.py weryfikuj umowa-podpisany.pdf
"""

import argparse
import asyncio
import getpass
import glob
import logging
import os
import sys
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

warnings.filterwarnings("ignore", message="DSA is deprecated")

import pkcs11
from asn1crypto import cms, pem, x509
from pkcs11 import Attribute, Mechanism, ObjectClass, TokenFlag
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, timestamps, validation
from pyhanko.sign.general import SigningError
from pyhanko.sign.pkcs11 import PKCS11Signer
from pyhanko.sign.signers.pdf_cms import PdfCMSSignedAttributes
from pyhanko_certvalidator import ValidationContext

SKROT = "sha256"
ZMIENNA_MODULU = "PODPIS_PKCS11"

# Typowe położenia bibliotek PKCS#11 polskich dostawców podpisu.
ZNANE_MODULY = [
    "/opt/pemheart*/lib/libencardp11.so",  # CenCert / PEM-HEART
    "/opt/proCertum*/*[pP][kK][cC][sS]*.so",  # Certum, karta
    "/opt/SimplySign*/*[pP][kK][cC][sS]*.so",  # Certum SimplySign (chmura)
    "/usr/lib/ccs/libccpkip11.so",  # CryptoCard Suite
    "/usr/lib/libeTPkcs11.so",  # SafeNet eToken
    "/usr/lib/opensc-pkcs11.so",  # OpenSC
    "/usr/lib/*/opensc-pkcs11.so",
]


class Blad(Exception):
    """Błąd, który pokazujemy użytkownikowi bez śladu stosu."""


class BrakModulu(Blad):
    """Nie znaleziono biblioteki PKCS#11."""


@dataclass
class Certyfikat:
    token: pkcs11.Token
    id: bytes
    x509: x509.Certificate
    lancuch: list  # certyfikaty CA zapisane na tym samym nośniku

    @property
    def wlasciciel(self):
        return nazwa(self.x509.subject)

    @property
    def do_podpisu(self):
        """Certyfikaty kwalifikowane mają użycie klucza nonRepudiation."""
        ku = self.x509.key_usage_value
        return ku is not None and "non_repudiation" in ku.native

    @property
    def aktualny(self):
        teraz = datetime.now(timezone.utc)
        return self.x509.not_valid_before <= teraz <= self.x509.not_valid_after


def nazwa(podmiot):
    return podmiot.native.get("common_name") or podmiot.human_friendly


# --- karta ------------------------------------------------------------------


def wczytaj_modul(sciezka):
    if not sciezka:
        trafienia = [p for wzor in ZNANE_MODULY for p in sorted(glob.glob(wzor))]
        if not trafienia:
            raise BrakModulu(
                "Nie znaleziono biblioteki PKCS#11. Zainstaluj oprogramowanie "
                "dostawcy podpisu i podaj ścieżkę do pliku .so opcją --modul "
                f"albo w zmiennej {ZMIENNA_MODULU}."
            )
        sciezka = trafienia[0]
    if not Path(sciezka).is_file():
        raise Blad(f"Nie ma takiej biblioteki PKCS#11: {sciezka}")
    try:
        return pkcs11.lib(str(Path(sciezka).resolve()))
    except (pkcs11.PKCS11Error, RuntimeError, OSError) as e:
        raise Blad(f"Nie można załadować {sciezka}: {e or type(e).__name__}") from e


def certyfikaty(lib):
    """Certyfikaty użytkownika ze wszystkich nośników; nie wymaga PIN-u."""
    wynik = []
    for slot in lib.get_slots(token_present=True):
        try:
            token = slot.get_token()
            if not token.flags & TokenFlag.TOKEN_INITIALIZED:
                continue
            with token.open() as sesja:
                obiekty = [
                    (o[Attribute.ID], x509.Certificate.load(o[Attribute.VALUE]))
                    for o in sesja.get_objects(
                        {Attribute.CLASS: ObjectClass.CERTIFICATE}
                    )
                ]
        except (pkcs11.PKCS11Error, ValueError) as e:
            print(f"Pomijam slot {slot.slot_id}: {type(e).__name__}", file=sys.stderr)
            continue
        ca = [c for _, c in obiekty if c.ca]
        wynik += [Certyfikat(token, i, c, ca) for i, c in obiekty if not c.ca]
    return wynik


def wybierz(lista, numer):
    if not lista:
        raise Blad("Nie znaleziono certyfikatu. Sprawdź czytnik, kartę i usługę pcscd.")
    if numer is not None:
        if not 1 <= numer <= len(lista):
            raise Blad(f"Nie ma certyfikatu nr {numer}. Zobacz: lista")
        wybrany = lista[numer - 1]
    else:
        kandydaci = [c for c in lista if c.do_podpisu and c.aktualny]
        if len(kandydaci) != 1:
            raise Blad(
                f"Certyfikatów pasujących do podpisu: {len(kandydaci)}. "
                "Sprawdź polecenie lista i wskaż numer opcją --cert."
            )
        wybrany = kandydaci[0]
    if not wybrany.aktualny:
        raise Blad(f"Certyfikat „{wybrany.wlasciciel}” jest poza okresem ważności.")
    return wybrany


def zapytaj_o_pin(token):
    return getpass.getpass(f"PIN do „{token.label.strip()}”: ")


def otworz_sesje(token, pytaj_o_pin=zapytaj_o_pin):
    """Loguje do karty. Jedna próba na uruchomienie, bo błędne PIN-y blokują kartę."""
    if token.flags & TokenFlag.USER_PIN_LOCKED:
        raise Blad("PIN jest zablokowany. Odblokuj kartę kodem PUK.")
    if token.flags & TokenFlag.USER_PIN_FINAL_TRY:
        print("UWAGA: to ostatnia próba przed zablokowaniem karty!", file=sys.stderr)
    if token.flags & TokenFlag.PROTECTED_AUTHENTICATION_PATH:
        print("Potwierdź podpis na czytniku lub w aplikacji dostawcy.")
        pin = pkcs11.PROTECTED_AUTH
    else:
        pin = pytaj_o_pin(token)
        if not pin:
            raise Blad("Nie podano PIN-u.")
    try:
        return token.open(user_pin=pin), pin
    except pkcs11.PinLocked as e:
        raise Blad("PIN jest zablokowany. Odblokuj kartę kodem PUK.") from e
    except (pkcs11.PinIncorrect, pkcs11.PinInvalid, pkcs11.PinLenRange) as e:
        raise Blad("Nieprawidłowy PIN. Kolejne pomyłki zablokują kartę.") from e


def zbuduj_podpisujacego(sesja, cert, pin):
    klucze = list(
        sesja.get_objects(
            {Attribute.CLASS: ObjectClass.PRIVATE_KEY, Attribute.ID: cert.id}
        )
    )
    if len(klucze) != 1:
        raise Blad("Na karcie nie ma klucza prywatnego dla tego certyfikatu.")
    # Karty kwalifikowane często żądają ponownego podania PIN-u przy samym podpisie.
    try:
        ponownie = klucze[0][Attribute.ALWAYS_AUTHENTICATE]
    except pkcs11.PKCS11Error:
        ponownie = False

    # Gdy karta nie liczy skrótu sama, robi to program, a karta tylko podpisuje.
    ec = cert.x509.public_key.algorithm == "ec"
    pelny = Mechanism.ECDSA_SHA256 if ec else Mechanism.SHA256_RSA_PKCS
    return PKCS11Signer(
        sesja,
        signing_cert=cert.x509,
        key_id=cert.id,
        ca_chain=cert.lancuch,
        use_raw_mechanism=pelny not in cert.token.slot.get_mechanisms(),
        base_sign_kwargs={"pin": pin} if ponownie else None,
    )


# --- podpisywanie -----------------------------------------------------------


def jest_pdf(plik):
    with open(plik, "rb") as f:
        return b"%PDF-" in f.read(1024)


async def podpisz_pdf(plik, podpisujacy, tsa, powod, miejsce):
    with open(plik, "rb") as f:
        pdf = IncrementalPdfFileWriter(f, strict=False)
        if pdf.prev.encrypted:
            raise Blad("PDF jest zaszyfrowany. Najpierw zdejmij z niego hasło.")
        zajete = {n for n, _, _ in fields.enumerate_sig_fields(pdf.prev)}
        nr = next(i for i in range(1, len(zajete) + 2) if f"Podpis{i}" not in zajete)
        wynik = await signers.async_sign_pdf(
            pdf,
            signers.PdfSignatureMetadata(
                field_name=f"Podpis{nr}",
                md_algorithm=SKROT,
                subfilter=fields.SigSeedSubFilter.PADES,
                reason=powod,
                location=miejsce,
            ),
            signer=podpisujacy,
            timestamper=tsa,
        )
        return wynik.getvalue()


async def podpisz_plik(plik, podpisujacy, tsa):
    with open(plik, "rb") as f:
        podpis = await podpisujacy.async_sign_general_data(
            f,
            SKROT,
            detached=True,
            use_cades=True,
            timestamper=tsa,
            signed_attr_settings=PdfCMSSignedAttributes(
                signing_time=datetime.now(timezone.utc)
            ),
        )
    return podpis.dump()


def domyslny_cel(plik, pdf):
    if pdf:
        return plik.with_name(f"{plik.stem}-podpisany.pdf")
    return plik.with_name(plik.name + ".p7s")


def podpisz(
    plik,
    cel,
    cert,
    pdf,
    pytaj_o_pin=zapytaj_o_pin,
    tsa=None,
    powod=None,
    miejsce=None,
):
    """Podpisuje plik wybranym certyfikatem i zapisuje wynik w cel."""
    znacznik = timestamps.HTTPTimeStamper(tsa) if tsa else None
    sesja, pin = otworz_sesje(cert.token, pytaj_o_pin)
    with sesja:
        podpisujacy = zbuduj_podpisujacego(sesja, cert, pin)
        if pdf:
            praca = podpisz_pdf(plik, podpisujacy, znacznik, powod, miejsce)
        else:
            praca = podpisz_plik(plik, podpisujacy, znacznik)
        dane = asyncio.run(praca)

    # Zapis przez plik tymczasowy: przerwanie nie zostawi uszkodzonego dokumentu.
    tmp = cel.with_name(f".{cel.name}.{os.getpid()}.tmp")
    try:
        tmp.write_bytes(dane)
        tmp.replace(cel)
    finally:
        tmp.unlink(missing_ok=True)


def polecenie_lista(args):
    lista = certyfikaty(wczytaj_modul(args.modul))
    if not lista:
        raise Blad("Nie znaleziono certyfikatu. Sprawdź czytnik, kartę i usługę pcscd.")
    for nr, c in enumerate(lista, 1):
        print(f"[{nr}] {c.wlasciciel}")
        print(f"    wystawca: {nazwa(c.x509.issuer)}")
        print(
            f"    ważny:    {c.x509.not_valid_before:%Y-%m-%d} – "
            f"{c.x509.not_valid_after:%Y-%m-%d}{'' if c.aktualny else '  (NIEWAŻNY)'}"
        )
        print(f"    podpis:   {'tak' if c.do_podpisu else 'nie (np. logowanie)'}")
        print(f"    nośnik:   {c.token.label.strip()}")
    return 0


def polecenie_podpisz(args):
    plik = args.plik
    pdf = jest_pdf(plik) and not args.cades
    cel = args.wyjscie or domyslny_cel(plik, pdf)
    if cel.exists() and (not args.nadpisz or cel.samefile(plik)):
        raise Blad(f"Plik {cel} już istnieje. Wybierz inny (-o) lub użyj --nadpisz.")
    if not pdf and (args.powod or args.miejsce):
        raise Blad("Opcje --powod i --miejsce działają tylko dla podpisu PDF.")

    cert = wybierz(certyfikaty(wczytaj_modul(args.modul)), args.cert)
    print(f"Dokument:   {plik}\nCertyfikat: {cert.wlasciciel}")
    if not cert.do_podpisu:
        print("UWAGA: ten certyfikat nie służy do podpisu dokumentów.", file=sys.stderr)

    podpisz(
        plik, cel, cert, pdf, tsa=args.tsa, powod=args.powod, miejsce=args.miejsce
    )
    print(f"Zapisano:   {cel}")
    return 0


# --- weryfikacja ------------------------------------------------------------


def wczytaj_ca(pliki):
    wynik = []
    for plik in pliki:
        dane = plik.read_bytes()
        if pem.detect(dane):
            ders = [d for _, _, d in pem.unarmor(dane, multiple=True)]
        else:
            ders = [dane]
        wynik += [x509.Certificate.load(d) for d in ders]
    return wynik


def pokaz_status(status, sprawdzano_ca, czas):
    dobry = status.intact and status.valid
    print(f"  podpisał(a): {nazwa(status.signing_cert.subject)}")
    print(f"  wystawca:    {nazwa(status.signing_cert.issuer)}")
    if czas:
        print(f"  czas:        {czas:%Y-%m-%d %H:%M:%S %Z} (deklarowany)")
    print(f"  integralność: {'OK' if dobry else 'BŁĄD, treść lub podpis zmienione'}")
    if not sprawdzano_ca:
        print("  zaufanie:    niesprawdzone (podaj certyfikat CA opcją --ca)")
        return dobry
    print(f"  zaufanie:    {'OK' if status.trusted else 'BRAK'}")
    return dobry and status.trusted


async def weryfikuj_pdf(plik, kontekst, sprawdzano_ca):
    wszystkie = True
    with open(plik, "rb") as f:
        podpisy = PdfFileReader(f, strict=False).embedded_regular_signatures
        if not podpisy:
            raise Blad("Dokument nie zawiera podpisów.")
        for p in podpisy:
            print(f"Podpis „{p.field_name}”")
            s = await validation.async_validate_pdf_signature(p, kontekst())
            dobry = pokaz_status(s, sprawdzano_ca, s.signer_reported_dt)
            if not s.docmdp_ok:
                print("  UWAGA: po podpisaniu wprowadzono niedozwolone zmiany")
                dobry = False
            elif s.coverage < validation.SignatureCoverageLevel.ENTIRE_FILE:
                print("  po tym podpisie dopisano dozwolone zmiany (np. kolejny podpis)")
            wszystkie &= dobry
    return wszystkie


async def weryfikuj_p7s(plik, dokument, kontekst, sprawdzano_ca):
    dane = plik.read_bytes()
    if pem.detect(dane):
        dane = pem.unarmor(dane)[2]
    ci = cms.ContentInfo.load(dane)
    if ci["content_type"].native != "signed_data":
        raise Blad("To nie jest plik podpisu CMS/CAdES.")
    dokument = dokument or plik.with_suffix("")
    if not dokument.is_file():
        raise Blad(f"Brak podpisanego pliku {dokument}. Wskaż go opcją --dokument.")
    with open(dokument, "rb") as f:
        s = await validation.async_validate_detached_cms(f, ci["content"], kontekst())
    print(f"Podpis pliku {dokument}")
    return pokaz_status(s, sprawdzano_ca, s.signer_reported_dt)


def polecenie_weryfikuj(args):
    korzenie = wczytaj_ca(args.ca)

    def kontekst():
        return ValidationContext(trust_roots=korzenie, allow_fetching=bool(korzenie))

    if jest_pdf(args.plik):
        praca = weryfikuj_pdf(args.plik, kontekst, bool(korzenie))
    else:
        praca = weryfikuj_p7s(args.plik, args.dokument, kontekst, bool(korzenie))
    return 0 if asyncio.run(praca) else 1


# --- wiersz poleceń ---------------------------------------------------------


def parser():
    p = argparse.ArgumentParser(description="Podpis elektroniczny kartą (PKCS#11).")
    pod = p.add_subparsers(dest="polecenie", required=True)

    karta = argparse.ArgumentParser(add_help=False)
    karta.add_argument(
        "--modul",
        default=os.environ.get(ZMIENNA_MODULU),
        help=f"biblioteka PKCS#11 dostawcy (lub zmienna {ZMIENNA_MODULU})",
    )

    x = pod.add_parser("lista", parents=[karta], help="pokaż certyfikaty na karcie")
    x.set_defaults(funkcja=polecenie_lista)

    x = pod.add_parser("podpisz", parents=[karta], help="podpisz dokument")
    x.add_argument("plik", type=Path)
    x.add_argument("-o", "--wyjscie", type=Path, help="plik wynikowy")
    x.add_argument("--cert", type=int, help="numer certyfikatu z polecenia lista")
    x.add_argument("--tsa", help="adres serwera znacznika czasu (RFC 3161)")
    x.add_argument("--powod", help="powód podpisu (PDF)")
    x.add_argument("--miejsce", help="miejsce podpisu (PDF)")
    x.add_argument("--cades", action="store_true", help="osobny plik .p7s także dla PDF")
    x.add_argument("--nadpisz", action="store_true", help="nadpisz plik wynikowy")
    x.set_defaults(funkcja=polecenie_podpisz)

    x = pod.add_parser("weryfikuj", help="sprawdź podpis w PDF lub .p7s")
    x.add_argument("plik", type=Path)
    x.add_argument("--dokument", type=Path, help="podpisany plik (dla .p7s)")
    x.add_argument(
        "--ca", type=Path, action="append", default=[], help="zaufany certyfikat CA"
    )
    x.set_defaults(funkcja=polecenie_weryfikuj)
    return p


BLEDY = (
    Blad,
    pkcs11.PKCS11Error,
    SigningError,
    timestamps.TimestampRequestError,
    validation.errors.SignatureValidationError,
    PdfError,
    OSError,
    ValueError,
)


def opis_bledu(e):
    if isinstance(e, pkcs11.PKCS11Error):
        return f"Błąd karty: {type(e).__name__} {e}".strip()
    return str(e) or type(e).__name__


def wycisz_logi():
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
    logging.getLogger("pyhanko_certvalidator").setLevel(logging.CRITICAL)


def main():
    wycisz_logi()
    args = parser().parse_args()
    try:
        return args.funkcja(args)
    except (KeyboardInterrupt, EOFError):
        komunikat = "Przerwano."
    except BLEDY as e:
        komunikat = opis_bledu(e)
    print(f"Błąd: {komunikat}", file=sys.stderr)
    return 2
