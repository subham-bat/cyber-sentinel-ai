# Sends SIMULATED rogue-service sightings, so you can watch the Anti-Honeypot page and incidents react.
# Simulated findings are labelled "simulated" and never change a device's real status.
#   -Kind listener    a Python script serving on port 8081 from a user folder on this computer
#   -Kind login       a web page on port 8443 asking for a password, with a self-signed certificate
#   -Kind newdevice   a device you never approved offering SSH and a password page
#                     (this adds a device named "simulated-rogue-server" to the Devices list)
param(
  [Parameter(Mandatory=$true)][string]$Password,
  [ValidateSet("listener", "login", "newdevice")][string]$Kind = "listener",
  [string]$Api = "http://localhost:8000"
)

$login = @{ username = "admin"; password = $Password } | ConvertTo-Json
$t = (Invoke-RestMethod -Method Post "$Api/api/auth/login" -ContentType "application/json" -Body $login).access_token
$h = @{ Authorization = "Bearer $t" }

$hostDev = @(Invoke-RestMethod "$Api/api/devices" -Headers $h) | Where-Object { $_.device_type -eq "Collector host" } | Select-Object -First 1
if (-not $hostDev) { throw "Start the collector first so the collector host exists." }

function Send-Services($deviceId, $services) {
  $body = @{ device_id = $deviceId; simulated = $true; services = $services } | ConvertTo-Json -Depth 5
  $r = Invoke-RestMethod -Method Post "$Api/api/services" -Headers $h -ContentType "application/json" -Body $body
  for ($i = 0; $i -lt $services.Count; $i++) {
    $x = $r.results[$i]
    "port {0,-5} -> {1}, risk {2}{3}" -f $services[$i].port, $x.status, $x.score, $(if ($x.incident_id) { "  INCIDENT RAISED" } else { "  (needs a second sign)" })
  }
}

switch ($Kind) {
  "listener" {
    Send-Services $hostDev.id @(@{ port = 8081; source = "listen"; process = "python.exe"; process_path = "C:\Users\demo\AppData\Local\Programs\Python\python.exe" })
  }
  "login" {
    Send-Services $hostDev.id @(@{ port = 8443; title = "Corporate Single Sign-On"; has_login_form = $true; cert_problem = "self_signed" })
  }
  "newdevice" {
    $body = @{ network_id = $hostDev.network_id; name = "simulated-rogue-server"; ip_address = "192.168.1.250"
               mac_address = "02:00:5e:53:00:99"; device_type = "Unknown"; is_trusted = $false } | ConvertTo-Json
    $dev = Invoke-RestMethod -Method Post "$Api/api/devices" -Headers $h -ContentType "application/json" -Body $body
    Send-Services $dev.id @(@{ port = 22 }, @{ port = 443; title = "Admin Login"; has_login_form = $true; cert_problem = "self_signed" })
  }
}
"Open the Anti-Honeypot page (and Live Threats). Click a row to see every sign and its points."
