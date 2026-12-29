# podpicdigi

Podpis elektroniczny kartą kryptograficzną przez PKCS#11, w oknie lub w terminalu.
PDF-y podpisuje w formacie PAdES, pozostałe pliki w CAdES (osobny plik `.p7s`).

Program sprawdzono na emulatorze karty (SoftHSM), jeszcze nie na prawdziwej karcie.

## Instalacja

```bash
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Potrzebne są też działająca usługa `pcscd`, sterownik czytnika (na Archu pakiet `ccid`)
i biblioteka PKCS#11 (`.so`) od dostawcy podpisu.

## Użycie

```bash
.venv/bin/python main.py                          # okno programu
.venv/bin/python main.py lista                    # certyfikaty na karcie
.venv/bin/python main.py podpisz umowa.pdf        # tworzy umowa-podpisany.pdf
.venv/bin/python main.py weryfikuj umowa-podpisany.pdf
```

Jeśli program nie znajdzie biblioteki karty, wskaż ją przyciskiem „Biblioteka karty…”,
opcją `--modul` albo zmienną `PODPIS_PKCS11`.

## Ograniczenia

- Program nie sprawdza, czy certyfikat unieważniono przed podpisaniem.
- Weryfikacja nie potwierdza, że podpis jest kwalifikowany.
- Kilka błędnych PIN-ów pod rząd blokuje kartę.
