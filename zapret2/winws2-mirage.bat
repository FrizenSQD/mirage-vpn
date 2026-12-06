@echo off
REM Кооперативный профиль Zapret 2.0 (winws2 + WinDivert) для Windows + MIRAGE VPN
REM Укажите актуальные пути к бинарнику winws2.exe и Lua-библиотекам bol-van/zapret2.

set ZAPRET2_DIR=C:\zapret2
set MIRAGE_LUA=%~dp0mirage-desync.lua

"%ZAPRET2_DIR%\winws2.exe" ^
  --wf-tcp=443,8443 --wf-udp=443,8443 ^
  --lua-init=@"%ZAPRET2_DIR%\lua\zapret-lib.lua" ^
  --lua-init=@"%ZAPRET2_DIR%\lua\zapret-antidpi.lua" ^
  --lua-init=@"%ZAPRET2_DIR%\lua\zapret-auto.lua" ^
  --lua-init=@"%MIRAGE_LUA%" ^
  --blob=fake_tls:@"%ZAPRET2_DIR%\files\fake\tls_clienthello_www_google_com.bin" ^
  --blob=fake_quic:@"%ZAPRET2_DIR%\files\fake\quic_initial_www_google_com.bin" ^
  --filter-tcp=443,8443 --filter-l7=tls,http ^
    --lua-desync=wssize:wsize=1:scale=6 ^
    --lua-desync=mirage_tcp_coop:blob=fake_tls:ip_autottl=-1,3-20:split_pos=1,midsld ^
  --new ^
  --filter-udp=443,8443 ^
    --lua-desync=mirage_udp_coop:blob=fake_quic:ip_autottl=-2,3-18:repeats=2
