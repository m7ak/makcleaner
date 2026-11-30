<p align="center"><img src="assets/icon.png" width="96" alt="MakCleaner"></p>

<h1 align="center">MakCleaner</h1>
<p align="center"><b>PC cleaner + optimizare RAM + antivirus pentru Windows 10/11 – gratuit și open source.</b><br>
Fără reclame, fără „versiune PRO”, fără telemetrie. Tot codul e aici.</p>

---

## Ce face

| Modul | Ce face |
|---|---|
| **Scanare inteligentă** | Un singur click: găsește fișierele inutile, caută viruși și verifică RAM-ul. Vezi rezultatul, apoi **Repară tot**. |
| **Curățare** | %TEMP%, Windows\Temp, cache Windows Update, Delivery Optimization, crash dumps, rapoarte de erori, log-uri, cache miniaturi, cache DirectX/NVIDIA/AMD, cache Chrome / Edge / Brave / Vivaldi / Firefox / Opera (toate profilurile), Discord, Spotify, Teams, Steam, Coșul de gunoi, cache DNS. |
| **Optimizare RAM** | Golește memoria ținută degeaba de toate procesele (EmptyWorkingSet) și, ca administrator, cache-ul „standby” – aceeași tehnică ca RAMMap/ISLC. Arată ce programe mănâncă cea mai multă memorie și le poate închide. |
| **Antivirus** | **Microsoft Defender** (motor complet, actualizat zilnic de Microsoft): stare, actualizare semnături, scanare rapidă / completă / folder, eliminare amenințări. **+ Scanerul MakCleaner**: listă de hash-uri malware (o poți extinde), detecție EICAR și euristici pentru trucuri clasice: extensii duble (`factura.pdf.exe`), nume inversate cu RTLO, scripturi în Startup, executabile ascunse în Temp, `autorun.inf` pe stick-uri. |
| **Carantină** | Fișierele periculoase sunt mutate și criptate (nu mai pot rula). Le poți restaura dacă a fost o alarmă falsă, sau le ștergi definitiv. |
| **Analiză disc** | Scanează toate fișierele: cele mai mari fișiere, **duplicate** (verificate prin hash, nu doar după nume), foldere goale, descărcări vechi. Ștergerea merge în **Coșul de gunoi**, deci se poate anula. |
| **Programe la pornire** | Vezi ce pornește odată cu Windows și dezactivează. Se poate reactiva oricând – nimic nu se pierde. |
| **Siguranță** | Punct de restaurare Windows înainte de curățare, fișierele în uz sunt sărite (nu forțează nimic), zonele de sistem sunt protejate, totul e scris în jurnal. |

## Instalare

**Varianta simplă:** descarcă `MakCleaner.exe` din [Releases](../../releases) și rulează-l. Pentru curățare completă: click dreapta → *Run as administrator* (sau butonul „Repornește ca administrator” din aplicație).

> Windows SmartScreen poate avertiza la prima pornire pentru că exe-ul nu e semnat digital (semnarea costă). Codul e public și exe-ul e construit automat de GitHub Actions din acest cod – poți verifica.

**Din cod sursă:** instalează [Python 3.10+](https://www.python.org/downloads/) și dublu-click pe `MakCleaner.bat`, sau:

```bat
python -m makcleaner
```

Nu are nevoie de niciun pachet extern – doar biblioteca standard Python.

## Linie de comandă (curățare automată)

```bat
MakCleaner.exe --clean      :: curăță fișierele inutile
MakCleaner.exe --ram        :: optimizează RAM
MakCleaner.exe --virus      :: scanare rapidă + carantină pentru amenințări confirmate
MakCleaner.exe --all        :: toate
```

Poți pune `--all` în *Task Scheduler* ca să ruleze săptămânal.

## Despre partea de antivirus – sincer

Un antivirus bun are nevoie de milioane de semnături actualizate zilnic și de analiză comportamentală. De aceea MakCleaner **nu reinventează roata**: folosește Microsoft Defender, care e deja în Windows și obține scoruri de top în testele AV-TEST, și adaugă peste el un scaner rapid propriu pentru trucurile pe care malware-ul le folosește des. Fișierele doar *suspecte* nu sunt șterse automat – tu decizi.

Semnături proprii: adaugă linii `sha256 NumeAmenintare` în `%LOCALAPPDATA%\MakCleaner\signatures.txt` (butonul din Setări).

## Construiește singur .exe-ul

```bat
build_exe.bat
```

sau fă un tag `v1.0.0` – GitHub Actions rulează testele pe Windows și Linux, construiește `MakCleaner.exe` și îl publică în Releases.

## Structura codului

```
makcleaner/
  core/        logica (fără interfață, testată)
    junk.py        categorii de fișiere inutile, scanare, curățare
    memory.py      RAM, CPU, discuri, procese, optimizare RAM (Win32 API)
    antivirus.py   scaner MakCleaner + integrare Microsoft Defender
    quarantine.py  carantină criptată, restaurare
    files.py       fișiere mari, duplicate, foldere goale
    startup.py     programe la pornire (registry + folder Startup)
    system.py      punct de restaurare, setări, jurnal
  ui/          interfața (tkinter, temă întunecată)
tests/         teste automate (inclusiv test headless al întregii interfețe)
```

Datele aplicației (setări, jurnal, carantină): `%LOCALAPPDATA%\MakCleaner`.

## Contribuie

Pull request-urile sunt binevenite: categorii noi de curățare, semnături, traduceri, design.

```bash
pip install pytest
python -m pytest
```

## Licență

[MIT](LICENSE) – folosește, modifică și distribuie liber.
