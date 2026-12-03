# Optional Charm VHS tape for recording a live interactive terminal session:
#   vhs demo/mement0.tape

Output docs/demo_live.gif
Set Shell "bash"
Set FontFamily "JetBrainsMono Nerd Font"
Set FontSize 18
Set Width 1200
Set Height 700
Set Padding 24
Set Theme "Catppuccin Mocha"

Type `whatif "sed -i 's/staging/prod/g' config.toml && rm -rf cache/"`
Enter
Sleep 1.5s
Type "d"
Enter
Sleep 2s
Type "y"
Enter
Sleep 1.5s

Type "undo"
Enter
Sleep 2s

Type "redo"
Enter
Sleep 1.5s

Type "recall"
Enter
Sleep 1.5s
Type "/"
Type "ECONNREFUSED"
Sleep 2s
Escape
Type "2"
Sleep 2s
Type "q"
