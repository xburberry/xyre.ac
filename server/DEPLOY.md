# Mettere online l'API di ACScan

> **Installazione attuale:** VPS AWS EC2 (Amazon Linux 2023, regione eu-north-1) con Elastic IP
> `13.61.245.122`, API su `https://13-61-245-122.sslip.io`, file in `/home/ec2-user/acscan`.
> Accesso: `ssh -i aaaaa.pem ec2-user@13.61.245.122`. I comandi Docker vanno lanciati con `sudo`.

Serve un server Linux raggiungibile da internet (un VPS da pochi euro basta) e un dominio
o sottodominio, ad esempio `ac.tuodominio.it`.

## 1. DNS

Crea un record **A** per il sottodominio che punta all'IP pubblico del server.
Se usi Cloudflare lascia il record in modalità "solo DNS" (nuvola grigia) almeno finché
Caddy non ha ottenuto il certificato.

### Senza un dominio tuo

Non serve comprarne uno: basta un nome gratuito che punti all'IP del server.

- **DuckDNS (consigliato):** accedi su duckdns.org, scegli un nome (es. `mioac`) e inserisci
  l'IP pubblico del server. Ottieni `mioac.duckdns.org`, che resta tuo finché lo tieni attivo.
  In `.env` metti `ACS_DOMAIN=mioac.duckdns.org`.
- **sslip.io (per provare subito, senza registrarsi):** il nome è l'IP stesso con i trattini,
  es. per `203.0.113.7` usi `ACS_DOMAIN=203-0-113-7.sslip.io`. Se cambi server cambia anche
  il nome, e quindi va ricompilato l'exe; il rilascio del certificato può essere rifiutato nei
  momenti in cui troppi utenti di sslip.io ne chiedono uno.

In entrambi i casi il resto della guida non cambia: Caddy ottiene il certificato da solo.

### Se usi un'istanza EC2 gratuita di AWS

Fai questi passi nella console AWS prima di proseguire:

1. **IP fisso:** in EC2 > Elastic IPs alloca un Elastic IP e associalo all'istanza. Senza, l'IP
   pubblico cambia a ogni stop/avvio e il nome smette di funzionare. Controlla nella pagina
   Billing che l'indirizzo IPv4 pubblico rientri nel tuo piano gratuito.
2. **Porte:** nel Security Group dell'istanza aggiungi due regole in ingresso, HTTP (80) e
   HTTPS (443), con origine `0.0.0.0/0`. Lascia SSH (22) limitata al tuo IP. Non aprire la 8787.
3. **Nome:** usa l'Elastic IP per DuckDNS o sslip.io come spiegato sopra. Il nome
   `ec2-...amazonaws.com` che AWS assegna da solo non va bene: Let's Encrypt non rilascia
   certificati per quel dominio.
4. **Sistema:** la guida è pensata per Ubuntu (utente `ubuntu`). Su Amazon Linux il comando di
   installazione di Docker qui sotto non include `docker compose`: è più semplice usare Ubuntu.
5. **Copia dei file dal PC** (dalla cartella `server`, con la chiave `.pem` dell'istanza):

```bash
scp -i chiave-aws.pem server.js docker-compose.yml Caddyfile .env private_key.pem ubuntu@IP_ELASTICO:/home/ubuntu/acscan/
```

   Crea prima la cartella con `ssh -i chiave-aws.pem ubuntu@IP_ELASTICO mkdir -p acscan`, e nei
   comandi successivi usa `/home/ubuntu/acscan` al posto di `/opt/acscan` e `sudo` davanti a `docker`.

## 2. Server

Installa Docker (`curl -fsSL https://get.docker.com | sh`) e apri le porte **80** e **443**
nel firewall. La porta 8787 non va aperta.

Copia sul server, nella stessa cartella (es. `/opt/acscan`), questi file:

| File | Note |
|---|---|
| `server.js` | l'API |
| `docker-compose.yml`, `Caddyfile` | avvio e HTTPS |
| `.env` | contiene il webhook: imposta `ACS_DOMAIN=ac.tuodominio.it` |
| `private_key.pem` | la chiave privata: non deve esistere altrove |

`keygen.js` non serve sul server.

Poi:

```bash
cd /opt/acscan
mkdir -p reports
chown -R 1000:1000 server.js private_key.pem reports
chmod 600 private_key.pem .env
docker compose up -d
docker compose logs -f
```

Nei log di Caddy deve comparire l'ottenimento del certificato. Verifica da qualsiasi PC:

```bash
curl https://ac.tuodominio.it/v1/challenge
```

Deve rispondere `{"nonce":"..."}`.

## 3. Client

Sul PC dove compili lo scanner imposta l'URL di default e ricompila:

```bash
node server/keygen.js https://ac.tuodominio.it
acscan\build.bat
```

`keygen.js` riusa la chiave privata esistente: non la rigenera. Da quel momento
`acscan.exe gioco.exe --player ID` invia il report da solo, senza `--api`.

## 4. Gestione

- **Report completi:** in `reports/` sul server, uno per invio. Il webhook riceve solo il riepilogo.
- **Build ufficiali:** metti in `.env` `ALLOWED_SCANNER_SHA256=<hash>` (hash SHA-256 di `acscan.exe`,
  più hash separati da virgola) e riavvia; il webhook segnala le build non riconosciute.
- **Cambio webhook:** modifica `WEBHOOK_URL` in `.env`, poi `docker compose up -d`.
- **Chiave compromessa:** cancella `private_key.pem`, rilancia `keygen.js`, ricompila e ridistribuisci
  l'exe. I vecchi exe smettono di funzionare.
- **Backup:** `private_key.pem` e `.env`. Senza la chiave gli exe già distribuiti non possono più inviare.
