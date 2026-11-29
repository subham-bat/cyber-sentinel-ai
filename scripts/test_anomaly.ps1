# Shows what the Anomaly AI currently knows, as plain text. Use it to check the collector is feeding data.
param([Parameter(Mandatory=$true)][string]$Password, [string]$Api = "http://localhost:8000")

$login = @{ username = "admin"; password = $Password } | ConvertTo-Json
$t = (Invoke-RestMethod -Method Post "$Api/api/auth/login" -ContentType "application/json" -Body $login).access_token
$h = @{ Authorization = "Bearer $t" }

foreach ($d in (Invoke-RestMethod "$Api/api/anomaly/devices" -Headers $h)) {
  if ($d.status -eq "no_data") { "{0,-28} no telemetry (collector not running on it)" -f $d.device_name; continue }
  "{0,-28} {1,-14} samples {2}/{3}  interval {4}s  unusual(24h) {5}  last sample {6}" -f $d.device_name, $d.status, $d.samples, $d.needed, $d.interval_seconds, $d.flagged_24h, $d.last_sample_at
}
