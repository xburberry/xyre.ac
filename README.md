# xyre.ac

Scanner anti-cheat user-mode per Windows x64 con invio cifrato dei report a un server.

## Struttura

| Cartella | Contenuto |
|---|---|
| `xyre/` | Lo scanner (`xyre.cpp`), il bersaglio di prova (`selftest.cpp`, `selftest_dll.cpp`) e `build.bat` |
| `server/` | L'API che riceve i report (`server.js`), la generazione chiavi (`keygen.js`) e i file per la messa online |

## Compilare

Serve Visual Studio con il carico di lavoro C++.

```bat
xyre\build.bat
```

Produce `xyre.exe`, `selftest.exe` e `acs_test_loader.dll` (questi ultimi due servono solo per i test).

## Usare

Si lancia **dopo** la partita, quando il giocatore viene chiamato a controllo: cerca le tracce che restano sul PC
anche se il cheat è già stato chiuso e scaricato. Non è un anti-cheat che gira durante il gioco.

Da eseguire come amministratore:

```bat
xyre.exe --player ID_GIOCATORE
```

- `gioco.exe` (facoltativo) analizza anche il processo di gioco, se è ancora aperto
- `--json file` salva il report in locale
- `--api URL` invia a un server diverso da quello di default
- `--selftest` esegue i test di logica

Codice di uscita: 0 pulito, 1 sospetto, 2 rilevamento grave.

## Server

Vedi [server/DEPLOY.md](server/DEPLOY.md). I segreti (`server/.env`, `server/private_key.pem`) non sono nel repository:
copia `server/.env.example` in `server/.env`, e genera la chiave con `node server/keygen.js URL_API`.

`xyre/acs_config.h` contiene la chiave **pubblica** del server e l'URL di default: va rigenerato con `keygen.js`
se si cambia chiave o indirizzo.

## Limiti

È uno scanner user-mode: non vede driver manual-mapped, DMA con firmware che imita hardware reale o hypervisor
ben fatti, e chi ha accesso kernel può falsificarne il report. I verdetti vanno sempre verificati da una persona.
