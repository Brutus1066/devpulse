# devpulse

Is this computer ready to work on? One program that checks the things you otherwise look up one by one.

![devpulse: the tool check, a list of build leftovers with the reason for each, and the timing of one HTTP request](docs/devpulse.png)

| Command | Answers |
|---------|---------|
| `devpulse doctor` | Are Git, Node.js, Rust, Python and Docker here and working? Enough disk space? SSH keys? |
| `devpulse ports` | Which program is using that port, and can other computers reach it? |
| `devpulse env` | What is wrong with my PATH? Is a `.env` file with secrets about to be committed? |
| `devpulse sweep` | Which build folders can go, and how much space is that? |
| `devpulse http` | Why is this address slow? What about its certificate? |
| `devpulse convert` | The same config file as JSON, YAML, TOML or `.env` |

`devpulse` alone opens a dashboard with the same six. It works on Windows, Linux and macOS, needs no setup, and only `http` contacts another computer: the one you name.

## Install

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/devpulse/main/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/devpulse/main/install.ps1 | iex
```

Both check the SHA-256 of what they download. Or take a file from [Releases](https://github.com/Brutus1066/devpulse/releases), or use `cargo install devpulse --locked` with Rust 1.89 or newer.

## Use

```
devpulse doctor --need git,node        # for scripts: fails when one of these is missing
devpulse ports 3000                    # who is on port 3000?
devpulse ports --scan-range 8000-9000  # and what do they say when connected to?
devpulse env dotenv                    # one section: path, vars, proxy, ci, dotenv, git, ssh
devpulse sweep ~/projects              # list, then ask which to delete
devpulse http -L https://example.com   # follow redirects
devpulse http -d '{"a":1}' -H 'Content-Type: application/json' http://localhost:3000/api
devpulse convert config.yaml --to json > config.json
devpulse completions bash              # also zsh, fish, powershell, elvish
```

`--json` works with every report. `--color never` or `NO_COLOR` turns colours off.

| Exit code | Meaning |
|-----------|---------|
| `0` | fine |
| `1` | a check failed, or nothing listens on the port you asked about |
| `2` | it could not do what you asked, or could not look everywhere |

## What sweep will and will not delete

A folder called `build` or `target` may hold your own work, so the name is not enough. devpulse offers a folder only when there is proof that a tool made it and can make it again:

| Folder | Proof |
|--------|-------|
| `node_modules` | `package.json` next to it, and a lock file there or higher up in the project |
| `target` | `Cargo.toml` next to it and Cargo's marker file inside, or `pom.xml` and Maven's folders |
| `venv`, `.venv` | `pyvenv.cfg` inside, and a list of its packages next to it |
| `__pycache__` | nothing but compiled `.pyc` files inside |
| `.next`, `.nuxt` | `package.json` next to it, and the framework's own files inside |
| `.gradle`, `.tox` | the Gradle or tox file next to it |
| `build` | CMake's cache inside and `CMakeLists.txt` next to it |
| other `build`, `dist` | a build file next to it, **and** git ignores the folder |

It never offers a folder with files that git tracks, with another git repository inside, or with parts it cannot read. These are listed under "Left alone" with the reason. Links are not followed. Every folder is checked again right before it is deleted.

Deleting is permanent; it does not go to the recycle bin. `-y` skips the question and deletes everything offered, so look at the list without it first.

## Good to know

- **ports** reads the system's own list. "All networks" means the program accepts connections from other computers; a firewall may still stop them. Names of other users' programs need administrator rights.
- **env** shows names of secrets, never their values, and hides logins in proxy addresses. Whether a file is ignored is git's own answer.
- **http** makes one request over HTTP/1.1, does not use a proxy, and gives up after 60 seconds. It uses your system's trusted certificates. When a redirect leads to another site, your own headers stay behind.
- **convert** refuses what the other format cannot hold, such as `null` in TOML, and names the place. Comments are lost. Dates become text, and everything from a `.env` file is text. It does not overwrite a file without `--force`.

## Licence

[MIT](LICENSE). Made by [kindware.dev](https://kindware.dev). Something wrong or missing? [Open an issue](https://github.com/Brutus1066/devpulse/issues).
