param([Parameter(Mandatory=$true)][string]$Password, [string]$Api = "http://localhost:8000")

$login = @{ username = "admin"; password = $Password } | ConvertTo-Json
$t = (Invoke-RestMethod -Method Post "$Api/api/auth/login" -ContentType "application/json" -Body $login).access_token
$h = @{ Authorization = "Bearer $t" }

$net = $null
foreach ($n in (Invoke-RestMethod "$Api/api/networks" -Headers $h)) { if ($n.name -eq "Home LAN") { $net = $n.id } }
$dev = $null
foreach ($d in (Invoke-RestMethod "$Api/api/devices?network_id=$net" -Headers $h)) { if ($d.device_type -eq "Collector host") { $dev = $d.id } }
if (-not $net -or -not $dev) { throw "Start the collector first so Home LAN and the collector host exist." }

function Send-Event($body) {
  $body.network_id = $net; $body.device_id = $dev
  Invoke-RestMethod -Method Post "$Api/api/events" -Headers $h -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 5)
}

"--- 1. Brute force (expect 45, medium)"
Send-Event @{ event_type="failed_login"; failed=$true; metadata_json=@{count=12} }
"--- 2. Lateral movement + 20 MB transfer (expect 53, medium)"
Send-Event @{ event_type="lateral_connection"; bytes_transferred=20971520; source_ip="10.231.7.245"; destination_ip="10.231.7.50" }
"--- 3. Rogue server, bad certificate (expect 52, medium)"
Send-Event @{ event_type="rogue_server"; metadata_json=@{ unregistered=$true; invalid_certificate=$true } }
"--- 4. Malicious domain + 10 MB transfer (expect 67, high)"
Send-Event @{ event_type="malicious_domain"; failed=$true; bytes_transferred=10485760 }
"--- 5. Full attack chain (expect 97, critical)"
Send-Event @{ event_type="rogue_server"; failed=$true; bytes_transferred=20971520; metadata_json=@{ unregistered=$true; invalid_certificate=$true } }
"--- 6. Honeytoken decoy accessed (expect critical)"
$decoy = Invoke-RestMethod -Method Post "$Api/api/decoys" -Headers $h -ContentType "application/json" -Body (@{ network_id=$net; name="Employee_Passwords.xlsx"; asset_type="Fake file" } | ConvertTo-Json)
Invoke-RestMethod -Method Post "$Api/api/decoys/$($decoy.id)/access" -Headers $h