# 🛡️ LocalSIEM: Blue Team Security Monitor

A free, open-source security dashboard for macOS. It shows what your Mac is doing right now: system load, network connections, camera and microphone use, and connections that look suspicious. Everything runs on your own machine and opens in your browser. Built for Apple Silicon (M1/M2/M3/M4).

![Python](https://img.shields.io/badge/Python-3.10%2B-blue) ![Flask](https://img.shields.io/badge/Flask-2.3%2B-green) ![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon-black) ![License](https://img.shields.io/badge/License-MIT-yellow)

![LocalSIEM Dashboard](screenshot.png)

---

## 📸 What It Does

| Feature | Description |
|---|---|
| 🖥️ System Monitor | Live CPU, RAM, GPU and disk gauges |
| 🌐 Network Traffic | 60-second send/receive chart |
| 🔌 Active Connections | TCP connections with process name and threat level |
| 🚨 Threat Detection | Flags suspicious ports, many ports from one IP, high connection counts and repeated SSH login failures |
| 🌍 IP Investigation | Location, ISP, traceroute and WHOIS for any external IP |
| 🚫 IP Blocking | Block an IP with the macOS firewall (`pf`) |
| 🌐 Active Websites | Sites your Mac is connected to, by name where one can be found |
| 📷 Privacy Monitor | Alerts when the camera or microphone turns on |
| 🖴 Disk Monitor | Drive usage bars, plus your own server/NAS paths |
| 🔒 Security Events | Live feed of alerts with one-click investigation |

---

## ⚙️ Requirements

- macOS on Apple Silicon (M1/M2/M3/M4)
- Python 3.10 or higher

> ⚠️ This app is **macOS only**. It uses macOS tools such as `ioreg`, `pfctl` and `log`.

---

## 🚀 Installation

### Option 1: One-Line Installer

```bash
curl -sSL https://raw.githubusercontent.com/sagar12-web/SIEM-Monitor/main/install.sh | bash
```

You can [read the script](install.sh) before you run it. It will:

- Download the app files to `~/LocalSIEM/`
- Install the Python dependencies in their own virtual environment
- Create a Desktop shortcut (double-click to launch)
- Create `LocalSIEM.app` in `~/Applications`
- Ask if you want to launch it now

### Option 2: Manual Install

```bash
git clone https://github.com/sagar12-web/SIEM-Monitor.git
cd SIEM-Monitor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 siem_server.py
```

Then open <http://localhost:5555> in your browser.

To stop the server, press `Ctrl + C` in the Terminal window where it is running.

---

## 🖥️ How To Use

### 🔍 Investigating an IP

1. Click **Investigate** on an event, or 🔍 in the connections table.
2. Wait for the panel to load. The traceroute can take up to 35 seconds.
3. The panel shows:
   - Country, city and ISP
   - Traceroute with a location for each hop
   - WHOIS information
   - Active connections to that IP

### 🚫 Blocking an IP

Click **BLOCK** in the connections table, in the investigation panel, or type an address in the **Block IP** box.

macOS asks for your administrator password each time you block or unblock. If you cancel, nothing changes and the dashboard tells you the IP was **not** blocked.

Blocks stay active after you stop LocalSIEM and are cleared when you restart your Mac. To remove them all by hand:

```bash
sudo pfctl -a com.apple/localsiem -F all
```

> Take care with addresses on your own network. Blocking your router cuts off your internet.

### 📷 Privacy Monitor

- 🟢 **INACTIVE**: device is off
- 🔴 **ACTIVE**: device is in use (the card blinks red and a banner appears)

Camera status comes from `ioreg`. Microphone status is a best guess based on which processes are using audio.

### 🖴 Adding a Disk or Server

1. In the Disk card, click **+ Add Server**.
2. Enter the mount path, for example `/Volumes/MyNAS`.
3. Enter a label, for example `Backup Server`.
4. Click **Add Disk**.

Custom disks have a cyan border. Click **✕** to remove one.

---

## 🚨 Threat Levels

| Level | Trigger |
|---|---|
| 🔴 CRITICAL | Two or more of the signals below at the same time |
| 🟠 HIGH | One IP using 10+ different service ports in 60 seconds, more than 150 new connections with one IP in 60 seconds, 10+ unanswered connection attempts to one IP, or a half-open inbound connection |
| 🟡 MEDIUM | A port on the watch list (for example 4444, 31337, 3389) |
| 🟢 LOW | Any other established external connection. This is normal traffic. |

Three or more failed SSH logins from one IP within about two minutes also create a HIGH event.

---

## 📝 Known Limitations

- An alert is a reason to look closer, not proof of an attack. Some normal software uses ports on the watch list.
- Without `sudo`, macOS only shows connections that belong to your own user account.
- It only sees connections that reach a program on your Mac. A scan that only hits closed ports will not show up.
- Alerts and disk settings are kept in memory and are lost when the server stops.
- Names in Active Websites come from reverse DNS, so they often show the hosting company instead of the site you visited.

---

## 🔐 Privacy

The server listens on `127.0.0.1` only, so other computers cannot open the dashboard. Requests from other websites in your browser are refused. When you investigate an IP, that address and the public hops on the route to it are sent to [ip-api.com](https://ip-api.com) over plain HTTP. The IP is also sent to WHOIS servers. External IPs are looked up through your DNS server.

---

## 📁 Project Structure

```
SIEM-Monitor/
├── siem_server.py     # Backend: Flask, Socket.IO and monitoring logic
├── dashboard.html     # Frontend: HTML, CSS and JavaScript
├── requirements.txt   # Python dependencies
├── install.sh         # macOS installer
├── vendor/            # Bundled Socket.IO and Chart.js
├── tests/             # Unit tests
└── screenshot.png     # Dashboard screenshot
```

## 🔧 Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Flask, Flask-SocketIO |
| System metrics | psutil, lsof, ioreg, system_profiler |
| Threat detection | Custom rules in `siem_server.py` |
| Firewall | macOS pf (`pfctl`) |
| Frontend | HTML5, CSS3, JavaScript, Chart.js, Socket.IO |
| IP lookup | ip-api.com, traceroute, whois, reverse DNS |

---

## 🤝 Contributing

Pull requests are welcome. For major changes, please open an issue first.

1. Fork the repo
2. Create your branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m 'Add my feature'`
4. Push: `git push origin feature/my-feature`
5. Run the tests: `python3 -m unittest discover tests`
6. Open a pull request

---

## ⚠️ Disclaimer

This tool is for **personal, local use** on your own machine. Do not use it to monitor networks or systems you do not own. IP blocking changes your firewall, so use it with care.

## 📄 License

[MIT License](LICENSE). Free to use, modify and distribute.
