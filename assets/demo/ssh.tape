# SSH keys: generate in the vault, list, lend to one command through a per-command
# SSH agent, export the public key. Writes ssh.gif. The grant is a session grant
# answered by the scripted prompt backend (the dialog a user would see).
Output "/work/out/ssh.gif"

Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 560
Set Padding 14
Set Framerate 20
Set TypingSpeed 28ms
Set WindowBar Colorful
Set BorderRadius 8
Set Theme { "name": "qbit-vault", "black": "#07121B", "red": "#F07A6A", "green": "#2FBF78", "yellow": "#E8B04A", "blue": "#2E9BE0", "magenta": "#7FD0EC", "cyan": "#91ECC5", "white": "#C7D9DE", "brightBlack": "#16303D", "brightRed": "#F07A6A", "brightGreen": "#91ECC5", "brightYellow": "#E8B04A", "brightBlue": "#7FD0EC", "brightMagenta": "#7FD0EC", "brightCyan": "#91ECC5", "brightWhite": "#FFFFFF", "background": "#07121B", "foreground": "#C7D9DE", "selection": "#16303D", "cursor": "#2E9BE0" }

Hide
Type "cd /root/demo/work/acme-api && export PS1='$ ' && clear" Enter
Show
Type "# generate an SSH key inside the vault: the private key is never written to a file" Enter
Sleep 400ms
Type "qbit-vault ssh-keygen SSH_GITHUB_KEY --global --comment ci@acme" Enter
Sleep 3s
Type "clear" Enter
Type "# list SSH keys: names, types and fingerprints, never a key" Enter
Type "qbit-vault ssh-list" Enter
Sleep 3500ms
Type "clear" Enter
Hide
Type "echo y > $QBIT_VAULT_SCRIPTED_ANSWERS && clear" Enter
Show
Type "# you approve the use of the key (the dialog is scripted in this recording)" Enter
Type "qbit-vault grant SSH_GITHUB_KEY --global --scope session" Enter
Sleep 2500ms
Type "clear" Enter
Type "# lend it to one command through a per-command SSH agent: no key file, no -i" Enter
Type "qbit-vault exec --ssh-agent SSH_GITHUB_KEY -- ssh-add -l" Enter
Sleep 3500ms
Type "clear" Enter
Type "# the public key is all that leaves the vault: add it to the server or to GitHub" Enter
Type "qbit-vault ssh-export SSH_GITHUB_KEY --public" Enter
Sleep 4s
