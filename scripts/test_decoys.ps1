# Touches a decoy file the way an intruder might, so you can watch the alert appear.
#   -Action read    open the file (needs the collector running as Administrator to be detected)
#   -Action modify  append text to the file (detected either way; the collector then restores a clean copy)
#   -Action delete  delete the file (detected either way; restored automatically)
param(
  [ValidateSet("read", "modify", "delete")][string]$Action = "read",
  [string]$Dir = (Join-Path $env:USERPROFILE "Documents\Sentinel_Decoys"),
  [string]$File = "Employee_Passwords.csv"
)

$path = Join-Path $Dir $File
if (-not (Test-Path -LiteralPath $path)) { throw "Decoy not found: $path. Start the collector first so it plants the decoys." }

switch ($Action) {
  "read"   { "Opening $File (first 3 lines of synthetic data):"; Get-Content -LiteralPath $path -TotalCount 3 }
  "modify" { Add-Content -LiteralPath $path -Value "tampered by test"; "Modified $File" }
  "delete" { Remove-Item -LiteralPath $path -Force; "Deleted $File" }
}
"Now watch the collector window and the Live Threats page. Allow up to 10 seconds."
