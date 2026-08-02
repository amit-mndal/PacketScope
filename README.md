# PacketScope — Network Traffic Intelligence Dashboard

Real-time Deep Packet Inspection dashboard. Captures and classifies
network packets by application, extracts domains from encrypted HTTPS
traffic via TLS SNI, applies a rule-based firewall engine, and streams
everything live to a web dashboard.




<img width="1883" height="877" alt="image" src="https://github.com/user-attachments/assets/cde4badb-95d3-4804-8d43-f7656ead508d" />


## Features
- Application detection — YouTube, Netflix, Facebook, 20+ apps
- HTTPS domain extraction via TLS SNI (without breaking encryption)
- Rule engine — block/allow/log by IP, domain, app, port, protocol
- Searchable packet logs with CSV export
- Security alerts for every rule violation
- Bandwidth charts, top talkers, top domains
- PCAP file support — replay real captured traffic

## Tech Stack
Python · FastAPI · WebSocket · SQLite · HTML · CSS · JavaScript

## Run in 3 commands
cd backend
pip install -r requirements.txt
uvicorn main:app --port 8000

Open http://localhost:8000 </br>
Login: admin / admin123

## How it works
1. Packet engine reads a real PCAP file or simulates live traffic
2. Each packet is classified by app using port + SNI analysis
3. Rule engine checks every packet — block / allow / log
4. FastAPI streams results live to browser via WebSocket
5. Dashboard updates in real time — no page refresh needed

## Project Structure

```bash
PacketScope/
├── backend/
│   ├── main.py              # FastAPI server, WebSocket, Authentication, REST APIs
│   ├── engine.py            # Packet engine, PCAP parser, traffic simulator
│   ├── rules.py             # Rule engine and packet inspection logic
│   ├── db.py                # SQLite database operations
│   └── requirements.txt     # Python dependencies
│
└── frontend/
    ├── index.html           # Main dashboard UI
    ├── login.html           # User authentication page
    └── static/
        ├── style.css        # Dark theme styling
        └── app.js           # WebSocket client, charts, search, rule visualization
```
