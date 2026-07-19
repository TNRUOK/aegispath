# ⚔️ AegisPath — Interactive Threat Modeling & Attack Path Simulator

<p align="center">
  <img src="https://img.shields.io/badge/built_with-Vanilla_JS-f7df1e?style=for-the-badge&logo=javascript&logoColor=black"/>
  <img src="https://img.shields.io/badge/methodology-STRIDE-ff4d4d?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/runs_in-browser-00c9ff?style=for-the-badge&logo=googlechrome&logoColor=white"/>
  <img src="https://img.shields.io/badge/no_backend-100%25_client--side-00ff88?style=for-the-badge"/>
</p>

> **AegisPath** is a fully browser-based, zero-dependency cybersecurity tool that lets you visually design a system architecture, automatically detect STRIDE threats, and simulate realistic attack paths — all in real time.

---

## 🎯 What Is AegisPath?

AegisPath combines three powerful capabilities:

| Feature | Description |
|---------|-------------|
| 🗺️ **Visual Threat Modeling** | Drag-and-drop nodes (servers, databases, users, APIs) onto an SVG canvas and connect them with directed data flows |
| 🛡️ **STRIDE Analysis** | Auto-detects **S**poofing, **T**ampering, **R**epudiation, **I**nformation Disclosure, **D**enial-of-Service, and **E**levation of Privilege threats across every node and connection |
| ⚡ **Attack Path Simulation** | Runs a depth-first graph traversal to find the most probable breach paths and plays them back in an animated "hacker terminal" with a **Compromise Probability** score |

---

## 🖥️ Live Demo

> Host it yourself in seconds — see [Getting Started](#-getting-started) below.  
> Or deploy to GitHub Pages for a public URL — see [GitHub Pages Deployment](#-deploy-to-github-pages).

---

## ✨ Features

- 🎨 **Cyberpunk dark UI** with glassmorphic panels, neon accents, and smooth micro-animations
- 🖱️ **Drag-and-drop canvas** — place and connect components freely with SVG edges
- 🔍 **Real-time STRIDE scanning** — threats update instantly as you modify the diagram
- 📊 **Security Score** — a live 0–100 posture score for the entire modeled system
- 🧭 **Attack path finder** — DFS-based pathfinding weighted by security controls (encryption, auth, firewalls)
- 💻 **Animated terminal log** — step-by-step playback of the simulated breach scenario
- 🔧 **Mitigation suggestions** — actionable fixes listed per vulnerable component
- 🌐 **Zero backend** — runs entirely in the browser, no server or database needed

---

## 📁 Project Structure

```
aegispath/
├── index.html          # Main page, SVG canvas container, UI layout
├── styles.css          # Dark-mode theme, animations, glassmorphism, responsive grid
├── app.js              # State manager, drag-and-drop, canvas renderer, event wiring
├── threatEngine.js     # STRIDE rule engine, security score calculator, mitigations
├── simulator.js        # DFS attack-path finder, risk scorer, terminal log driver
├── .gitignore
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites

- A modern browser (Chrome, Firefox, Edge, Safari)
- **Python 3** (for the local dev server) — or any static file server

### 1. Clone the repository

```bash
git clone https://github.com/TNRUOK/aegispath.git
cd aegispath
```

### 2. Start a local server

**Using Python (recommended):**
```bash
python -m http.server 8000
```

**Using Node.js (`npx`):**
```bash
npx serve .
```

**Using VS Code:**  
Install the [Live Server](https://marketplace.visualstudio.com/items?itemName=ritwickdey.LiveServer) extension and click **Go Live**.

### 3. Open in browser

```
http://localhost:8000
```

> ⚠️ Do **not** open `index.html` directly via `file://` — browsers block ES module imports from the filesystem. Always use a local server.

---

## 🕹️ How to Use

### Step 1 — Add Components
Click the **"Add Node"** button in the toolbar and select a component type:
- 🖥️ Web Server / API Gateway
- 🗄️ Database
- 👤 User / Client
- 🔥 Firewall
- ☁️ Cloud Service

Give each node a name and optionally assign **security controls** (e.g., TLS encryption, MFA, firewall rules).

### Step 2 — Connect Components
Drag from one node's **output port** to another's **input port** to create a directed data flow. You can label each connection with its protocol (HTTP, HTTPS, SQL, gRPC, etc.).

### Step 3 — Run Threat Analysis
The **STRIDE engine** runs automatically. Check the right panel for:
- 🔴 High / 🟡 Medium / 🟢 Low severity threats per component
- 📋 Mitigation suggestions for each detected threat
- 📈 Overall **Security Score** (top-right badge)

### Step 4 — Simulate an Attack
Press **"Run Simulation"** to:
1. Find all possible attack paths through the graph
2. Score each path by compromise probability (penalized by your security controls)
3. Animate the worst-case breach in the **terminal log panel**

### Step 5 — Iterate & Harden
Add more controls, reroute sensitive flows through firewalls, or split trust boundaries — and watch the score improve in real time.

---

## 🧠 How It Works

### STRIDE Threat Engine (`threatEngine.js`)

The engine applies rule-based checks to every node and edge:

| STRIDE Category | Example Rule |
|-----------------|--------------|
| **Spoofing** | No authentication on an inbound connection → flag as spoofable |
| **Tampering** | Unencrypted data flow to a database → data tamper risk |
| **Repudiation** | No logging configured on a critical service → non-repudiation gap |
| **Information Disclosure** | Sensitive data node reachable via HTTP (not HTTPS) |
| **Denial of Service** | Public-facing node with no rate limiting or firewall |
| **Elevation of Privilege** | User-role node has a direct path to a privileged internal service |

Each violation decreases the **Security Score** and adds an entry to the mitigation list.

### Attack Path Simulator (`simulator.js`)

1. Treats the diagram as a directed graph
2. Uses **Depth-First Search** to enumerate all paths from external entry points to sensitive targets
3. Assigns each hop a **risk penalty** based on missing controls (no TLS, no auth, no firewall)
4. Selects the highest-risk path and plays it back in the terminal with per-step commentary and a final **Compromise Probability %**

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Structure | HTML5 semantic markup |
| Styling | Vanilla CSS (custom properties, keyframe animations, glassmorphism) |
| Logic | Vanilla JavaScript (ES6 modules) |
| Graphics | SVG (inline, manipulated via DOM API) |
| Fonts | Google Fonts — *Outfit*, *Share Tech Mono* |
| Server | Python `http.server` (dev only) |

**No frameworks. No bundlers. No npm. Just open-standard web tech.**

---

## 📸 Screenshots

> Coming soon — add your screenshots to `assets/` and reference them here.

---

## 🌐 Deploy to GitHub Pages

1. Go to your repo on GitHub → **Settings** → **Pages**
2. Under *Source*, select **Deploy from a branch**
3. Choose branch `main`, folder `/ (root)`
4. Click **Save**

Your app will be live at:
```
https://tnruok.github.io/aegispath/
```

---

## 🗺️ Roadmap

- [ ] JSON export / import of threat models
- [ ] PDF report generation
- [ ] Pre-built scenario templates (e-commerce, cloud microservices, IoT)
- [ ] Custom node type editor
- [ ] MITRE ATT&CK technique mapping
- [ ] Collaborative mode (multi-user via WebRTC)

---

## 🤝 Contributing

Contributions are welcome!

```bash
# Fork the repo, then:
git checkout -b feature/your-feature-name
# Make your changes
git commit -m "feat: describe your change"
git push origin feature/your-feature-name
# Open a Pull Request
```

Please follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 👤 Author

**TNRUOK**  
🔗 [github.com/TNRUOK](https://github.com/TNRUOK)

---

<p align="center">
  <sub>Built with ⚔️ for the cybersecurity community</sub>
</p>
