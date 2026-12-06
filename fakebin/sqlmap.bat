@echo off
REM Fake sqlmap for local pipeline testing (Windows).
REM If the URL contains vuln.php -> report a vulnerable page and a DB list.
echo %* | findstr /C:"vuln.php" >nul
if errorlevel 1 goto clean
echo back-end DBMS: MySQL
echo Parameter id is vulnerable
echo available databases [4]:
echo [*] information_schema
echo [*] dvwa
echo [*] users_db
echo [*] shop_orders
echo Database: dvwa
echo Table: dvwa.users [5 entries]
exit /b 0
:clean
echo back-end DBMS: MySQL
echo no injection points
exit /b 0
