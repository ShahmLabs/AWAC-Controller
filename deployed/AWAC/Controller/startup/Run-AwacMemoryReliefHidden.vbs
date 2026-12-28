Option Explicit

Dim shell, quote, pwsh, command, script, state, prefix
Set shell = CreateObject("WScript.Shell")
quote = Chr(34)
pwsh = quote & "C:\Program Files\PowerShell\7\pwsh.exe" & quote
prefix = " -NoProfile -NonInteractive -WindowStyle Hidden "

If WScript.Arguments.Count <> 1 Then WScript.Quit 2
Select Case WScript.Arguments(0)
    Case "cache"
        script = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\AWAC\MemoryPressure\Invoke-AwacMemoryRelief.ps1"
        command = pwsh & prefix & "-File " & quote & script & quote
    Case "gaming"
        state = "C:\ProgramData\HomeLab\AWAC\"
        script = "& 'C:\Program Files\HomeLab\AWAC\Runtime\Scripts\python.exe' -u -B '" & state & _
            "Manage-AwacGamingPressure.py' *> '" & state & "gaming-whispersubs-latest.log'; exit $LASTEXITCODE"
        command = pwsh & prefix & "-Command " & quote & script & quote
    Case Else
        WScript.Quit 2
End Select

WScript.Quit shell.Run("""C:\Program Files\Python313\pythonw.exe"" -I -S -B -c ""import sys,subprocess as s;sys.exit(s.call(sys.argv[1:],creationflags=s.CREATE_NO_WINDOW))"" " & command, 0, True)
