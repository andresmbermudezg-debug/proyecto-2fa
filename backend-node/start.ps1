# Iniciar backend con variables de entorno
$env:JWT_ACCESS_SECRET='super_secreto_access_64chars'
$env:JWT_REFRESH_SECRET='super_secreto_refresh_64chars'
$env:PORT='3000'
$env:FRONTEND_URL='http://localhost:4200'

Write-Host "🚀 Iniciando backend Node con SQLite..."
node src/server.js
