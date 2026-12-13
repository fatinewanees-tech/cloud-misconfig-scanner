@echo off
REM Windows one-click demo: installs the one dependency, scans the insecure sample, and opens the HTML report.
REM To scan your own Terraform folder:  py -m scanner C:\path\to\your\terraform --html report.html
cd /d "%~dp0"
py -m pip install -q -r requirements.txt --index-url https://pypi.org/simple
py -m scanner samples\insecure --html report.html
start "" report.html
pause
