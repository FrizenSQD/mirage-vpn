@echo off
REM Клиентский профиль Zapret 2.0 (Windows winws2 + WinDivert) для MIRAGE v3.1
REM
REM ВАЖНО:
REM   1. Используются строго --wf-tcp-out / --wf-tcp-in (winws2 API).
REM   2. `--in-range=-s5556` и `--lua-desync=circular` стоят СТРОГО ДО `--payload=tls_client_hello`,
REM      чтобы входящие пустые RST доходили до детектора circular!
REM   3. В Windows TCP Timestamps выключены по умолчанию. Для 48-битной метки выполните от администратора:
REM        netsh int tcp set global timestamps=enabled
REM   4. В client.json установите "use_zapret2": true.

set ZAPRET2_DIR=C:\zapret2
set MIRAGE_LUA=%~dp0mirage-tagged-desync.lua
set DESYNC_KEY=REPLACE_WITH_32HEX_KEY_FROM_MIRAGE_ZAPRET2_GEN

"%ZAPRET2_DIR%\winws2.exe" ^
  --wf-tcp-out=443 --wf-tcp-in=443 ^
  --lua-init=@"%ZAPRET2_DIR%\lua\zapret-lib.lua" ^
  --lua-init=@"%ZAPRET2_DIR%\lua\zapret-antidpi.lua" ^
  --lua-init=@"%ZAPRET2_DIR%\lua\zapret-auto.lua" ^
  --lua-init=@"%MIRAGE_LUA%" ^
  --blob=fake_tls:@"%ZAPRET2_DIR%\files\fake\tls_clienthello_www_google_com.bin" ^
  --filter-tcp=443 --in-range=-s5556 ^
    --lua-desync=circular:fails=2:time=300:retrans=2 ^
    --payload=tls_client_hello ^
    --lua-desync=mirage_tagged_fake:strategy=1:blob=fake_tls:key=%DESYNC_KEY%:repeats=1 ^
    --lua-desync=multisplit:strategy=1:pos=1,midsld ^
    --lua-desync=hostfakesplit:strategy=2:midhost=host-2:tcp_ts_up:ip_autottl=-1,3-20 ^
    --lua-desync=multidisorder:strategy=3:pos=1,midsld
