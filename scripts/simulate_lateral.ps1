# Sends SIMULATED lateral-movement connections for the collector host, so you can watch the page and incidents react.
# Simulated paths are labelled "simulated", ignore the learning window, and never touch the device's real status.
#   -Kind rdp       one new Remote Desktop path to another device   (listed for review, no incident: one sign only)
#   -Kind inbound   another device connects INTO this computer over SMB with a logon account   (incident, medium)
#   -Kind sweep     Remote-management connections to four different devices   (incident from the third one on)
param(
  [Parameter(Mandatory=$true)][string]$Password,
  [ValidateSet("rdp", "inbound", "sweep")][string]$Kind = "inbound",
  [string]$Api = "http://localhost:8000"
)

$login = @{ username = "admin"; password = $Password } | ConvertTo-Json
$t = (Invoke-RestMethod -Method Post "$Api/api/auth/login" -ContentType "application/json" -Body $login).access_token
$h = @{ Authorization = "Bearer $t" }

$all = @(Invoke-RestMethod "$Api/api/devices" -Headers $h)
$hostDev = $all | Where-Object { $_.device_type -eq "Collector host" } | Select-Object -First 1
if (-not $hostDev) { throw "Start the collector first so the collector host exists." }
$peers = @($all | Where-Object { $_.id -ne $hostDev.id -and $_.network_id -eq $hostDev.network_id } | ForEach-Object { $_.ip_address })
for ($i = 1; $peers.Count -lt 4; $i++) { $peers += "10.254.254.$i" }   # stand-ins when the LAN has few devices

function Send-Flow($direction, $peer, $port, $account) {
  $f = @{ direction = $direction; peer_ip = $peer; port = $port }
  if ($account) { $f.account = $account }
  $body = @{ device_id = $hostDev.id; simulated = $true; flows = @($f) } | ConvertTo-Json -Depth 5
  $r = Invoke-RestMethod -Method Post "$Api/api/flows" -Headers $h -ContentType "application/json" -Body $body
  $x = $r.results[0]
  "{0,-8} {1,-16} port {2,-5} -> {3}, risk {4}{5}" -f $direction, $peer, $port, $x.status, $x.score, $(if ($x.incident_id) { "  INCIDENT RAISED" } else { "  (listed for review)" })
}

switch ($Kind) {
  "rdp"     { Send-Flow "outbound" $peers[0] 3389 $null }
  "inbound" { Send-Flow "inbound" $peers[0] 445 "SIMULATED\attacker" }
  "sweep"   { 0..3 | ForEach-Object { Send-Flow "outbound" $peers[$_] 5985 $null } }
}
"Open the Lateral Movement page (and Live Threats for incidents). Tests are shown with a dashed amber line."
