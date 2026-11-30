# Sends ONE simulated abnormal interval for the collector host, so you can watch the Anomaly AI react.
# Simulated intervals are labelled "simulated", never train the model, and never merge with real incidents.
#   -Kind exfil     large outbound transfer (about 40x normal)
#   -Kind scan      many connections to many new addresses
#   -Kind logons    burst of failed logons
param(
  [Parameter(Mandatory=$true)][string]$Password,
  [ValidateSet("exfil", "scan", "logons")][string]$Kind = "exfil",
  [string]$Api = "http://localhost:8000"
)

$login = @{ username = "admin"; password = $Password } | ConvertTo-Json
$t = (Invoke-RestMethod -Method Post "$Api/api/auth/login" -ContentType "application/json" -Body $login).access_token
$h = @{ Authorization = "Bearer $t" }

$dev = $null
foreach ($d in (Invoke-RestMethod "$Api/api/anomaly/devices" -Headers $h)) { if ($d.status -eq "active" -or $d.status -eq "learning") { $dev = $d; break } }
if (-not $dev) { throw "No device is sending telemetry yet. Start the collector first." }
if ($dev.status -ne "active") { throw "$($dev.device_name) is still learning ($($dev.samples) of $($dev.needed) samples). Try again when it says Watching." }

$b = $dev.baseline
$body = @{
  device_id = $dev.device_id; interval_seconds = $dev.interval_seconds
  bytes_sent_ps = $b.bytes_sent_ps.typical; bytes_recv_ps = $b.bytes_recv_ps.typical
  packets_sent_ps = $b.packets_sent_ps.typical; packets_recv_ps = $b.packets_recv_ps.typical
  connections = [math]::Round($b.connections.typical); remote_ips = [math]::Round($b.remote_ips.typical)
  new_remote_ips = 0; failed_logons = 0; simulated = $true
}
switch ($Kind) {
  "exfil"  { $body.bytes_sent_ps = [math]::Max(40 * $b.bytes_sent_ps.normal_max, 5MB) }
  "scan"   { $body.connections = [int][math]::Ceiling([math]::Max(8 * $b.connections.normal_max, 150)); $body.remote_ips = [int][math]::Ceiling([math]::Max(8 * $b.remote_ips.normal_max, 80)); $body.new_remote_ips = 60 }
  "logons" { $body.failed_logons = 25 }
}
$r = Invoke-RestMethod -Method Post "$Api/api/metrics" -Headers $h -ContentType "application/json" -Body ($body | ConvertTo-Json)
"Device: $($dev.device_name)   Scenario: $Kind"
"Flagged: $($r.flagged)   Risk: $($r.risk)"
$r.reasons | ForEach-Object { "  - $_" }
"Open Live Threats (a simulated Anomaly incident) and the Anomaly AI page (amber dot)."

