# How to install PDFVault (the very simple version)

No AI needed. Follow the steps in order. Each step tells you what you should see.

**Pick the part you need:**

| I want to… | Go to |
|---|---|
| Just use it | [Part 1](#part-1-just-use-it) |
| Use it with no internet | [Part 2](#part-2-use-it-with-no-internet) |
| Check my copy wasn't tampered with | [Part 3](#part-3-check-your-copy-is-the-real-one) |
| Put the website back online (it broke, or I moved accounts) | [Part 4](#part-4-put-the-website-back-online-github-pages) |
| Run it on my own computer as a website | [Part 5](#part-5-run-it-on-your-own-computer) |
| Change the code and rebuild it | [Part 6](#part-6-change-the-code-and-rebuild-it) |
| Something went wrong | [Part 7](#part-7-if-something-goes-wrong) |

Words you'll see:
- **Repo** = the folder of code that lives on GitHub (github.com/prius707/pdfvault).
- **Terminal** = the app where you type commands. Mac: open **Terminal** (press ⌘ + Space, type `Terminal`, press Enter). Windows: open **PowerShell** from the Start menu.
- When you see a grey box with a command in it, type it (or copy-paste it) into the Terminal and press **Enter**.

---

## Part 1: Just use it

1. Open a web browser (Chrome, Safari, Firefox or Edge).
2. Go to **https://pdf.prius.observer**
3. Done. You should see the PDFVault page with tabs at the top that say **Combine & Protect**, **Sign & Edit**, **Check** and **Unlock**.

Nothing gets installed. Your files never leave your computer, even on the website.

---

## Part 2: Use it with no internet

There's a single file, `PDFVault.html`, that holds the whole app.

1. Go to **https://github.com/prius707/pdfvault/releases/latest**
2. Under **Assets**, click **PDFVault.html** to download it.
3. Find it in your **Downloads** folder and double-click it. It opens in your browser.
4. You can unplug the internet now. It still works.

> The only thing that doesn't work offline is the page preview in **Sign & Edit** and **Black out**. Everything else does.

Keep that file somewhere safe (a USB stick works too). It's the whole app.

---

## Part 3: Check your copy is the real one

This proves nobody changed the file. It's optional but good for very private documents.

1. Download **SHA256SUMS** from the same Releases page as Part 2, into the same folder as `PDFVault.html`.
2. Open the Terminal and go to that folder:
   ```bash
   cd ~/Downloads
   ```
3. Make the file's fingerprint:
   - **Mac:**
     ```bash
     shasum -a 256 PDFVault.html
     ```
   - **Windows (PowerShell):**
     ```powershell
     Get-FileHash PDFVault.html
     ```
   - **Linux:**
     ```bash
     sha256sum PDFVault.html
     ```
4. Open `SHA256SUMS` with any text editor. Compare the long string of letters and numbers next to `PDFVault.html` with what the Terminal printed (upper or lower case doesn't matter).
   - **Same?** Good, it's the real one.
   - **Different?** Don't use it. Download it again.

---

## Part 4: Put the website back online (GitHub Pages)

The website is just the files in the repo's `docs` folder, shown by GitHub for free. If the site is down, or you're setting it up on a new account, do this.

### 4a. Make sure the code is on GitHub
1. Go to **https://github.com/prius707/pdfvault**
2. You should see folders called `docs`, `web`, `src`, `tools`. If you do, skip to 4b.
3. If the repo is gone but you have the folder on your computer: on GitHub click **+** (top right) → **New repository** → name it `pdfvault` → **Create repository**. Then in the Terminal, inside your `pdfvault` folder:
   ```bash
   git remote set-url origin https://github.com/YOUR-NAME/pdfvault.git
   git push -u origin main
   ```
   (Replace `YOUR-NAME` with your GitHub username.)

### 4b. Turn on GitHub Pages
1. On the repo page, click **Settings** (top row, the gear).
2. In the left menu, click **Pages**.
3. Under **Build and deployment**:
   - **Source:** `Deploy from a branch`
   - **Branch:** `main` and folder `/docs`
   - Click **Save**.
4. Wait about 1 minute and refresh. A box at the top says **Your site is live at …**. Click it.

### 4c. Use your own web address (pdf.prius.observer)
Skip this if the `github.io` address is fine for you.

1. Still in **Settings → Pages**, under **Custom domain**, type `pdf.prius.observer` and click **Save**.
2. Log in to the place where you bought `prius.observer` (your domain/DNS company).
3. Add a DNS record:
   - **Type:** `CNAME`
   - **Name / Host:** `pdf`
   - **Value / Target:** `prius707.github.io` (use your own GitHub username if it changed)
4. Wait 10 minutes to a few hours. Back in **Settings → Pages**, when it says the DNS check passed, tick **Enforce HTTPS**.

> The `docs/CNAME` file in the repo holds the web address. If you change the address, GitHub updates that file for you.

### 4d. Updating the website later
Anything pushed to the `main` branch goes live by itself in about a minute. You can watch it under the repo's **Actions** tab (green tick = live).

---

## Part 5: Run it on your own computer

Use this if you want the website version without GitHub, e.g. on your home network. You need Python 3 (Macs and Linux already have it; on Windows get it from **python.org**, and tick **Add Python to PATH** when installing).

1. Download the code: on **https://github.com/prius707/pdfvault** click the green **Code** button → **Download ZIP**. Unzip it.
2. Open the Terminal and go into the unzipped folder:
   ```bash
   cd ~/Downloads/pdfvault-main
   ```
3. Start it:
   ```bash
   python3 deploy/serve.py
   ```
   (On Windows, if `python3` isn't found, type `python` instead.)
4. Open your browser at **http://localhost:8443** (the Terminal prints the exact address).
5. To stop it, click the Terminal and press **Ctrl + C**.

Want it on other devices in your house, with a padlock? See [`deploy/README.md`](deploy/README.md) (Caddy, Nginx, or `serve.py` with a certificate).

---

## Part 6: Change the code and rebuild it

Only needed if you edit the files. You need **git**, **Python 3** and **Zig**.

1. **Get the code** (Terminal):
   ```bash
   git clone https://github.com/prius707/pdfvault.git
   cd pdfvault
   ```
2. **Get Zig** (it turns the C code into the app's engine): go to **https://ziglang.org/download/**, download the one for your computer, unzip it. Remember where the folder is. Version **0.17.1** gives the exact same engine as the live site.
3. **Make your edits.**
   - Text, buttons, looks → files in `web/` (`index.html`, `app.js`, `sign.js`, `style.css`).
   - Encryption/PDF engine → files in `src/` (C code).
   - Don't edit `docs/` or `PDFVault.html` by hand. The build makes them.
4. **Build:**
   ```bash
   python3 tools/build.py --zig /path/to/zig-folder/zig
   ```
   Didn't touch anything in `src/`? You can skip Zig:
   ```bash
   python3 tools/build.py --no-wasm
   ```
   It should end with a line about writing `SHA256SUMS` and no red errors.
5. **Try it:** `python3 deploy/serve.py`, then open http://localhost:8443 (see Part 5).
6. **Put it live:**
   ```bash
   git add -A
   git commit -m "Say what you changed"
   git push
   ```
   About a minute later it's on the website (Part 4d).
7. **(Optional) Make a new offline download:** on GitHub go to **Releases → Draft a new release**, make a new tag (like `v1.1.0`), drag in `PDFVault.html` and `SHA256SUMS`, and click **Publish release**. Add a line to [`CHANGELOG.md`](CHANGELOG.md) too.

---

## Part 7: If something goes wrong

| What you see | What to do |
|---|---|
| The website shows an old version | Hard-refresh: **⌘ + Shift + R** (Mac) or **Ctrl + Shift + R** (Windows). |
| "404 There isn't a GitHub Pages site here" | Redo Part 4b. Check the branch is `main` and the folder is `/docs`. |
| Website works on `github.io` but not on `pdf.prius.observer` | The DNS record is missing or wrong. Redo Part 4c, then wait. |
| Padlock warning / "not secure" on your domain | Wait for the DNS check, then tick **Enforce HTTPS** (Part 4c step 4). |
| `git push` asks for a password and refuses it | GitHub needs a token, not your password. Easiest fix: install **GitHub Desktop** (desktop.github.com) and push from there, or run `gh auth login` if you have the GitHub CLI. |
| `python3: command not found` | Install Python 3 from python.org, or try `python` instead of `python3`. |
| `zig: not found` when building | Give the full path to Zig: `--zig /full/path/to/zig`. Or use `--no-wasm` if you didn't change `src/`. |
| The engine check in the app says the hash doesn't match | You rebuilt the engine and the page is using an old copy. Rebuild with `tools/build.py` (it updates the pin) and hard-refresh. |
| I forgot the password to a protected file | Nobody can open it, including you, and that's the point. There's no backdoor. Keep passwords in a password manager. |
