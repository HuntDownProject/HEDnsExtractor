@echo off
echo HEDnsExtractor Web App Launcher

REM Check if the API server is already running
netstat -ano | findstr :8080 > nul
if %errorlevel% equ 0 (
    echo API server is already running on port 8080
) else (
    echo Starting API server on port 8080...
    start "HEDnsExtractor API" cmd /c "go run cmd/api/api.go"
    
    echo Waiting for API server to start...
    timeout /t 3 /nobreak > nul
    echo API server started successfully!
)

echo Starting Web App on port 3000...
go run cmd/webapp/webapp.go

echo Press any key to exit...
pause > nul
