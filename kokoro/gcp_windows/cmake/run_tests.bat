:: Copyright 2023 Google LLC
::
:: Licensed under the Apache License, Version 2.0 (the "License");
:: you may not use this file except in compliance with the License.
:: You may obtain a copy of the License at
::
::      http://www.apache.org/licenses/LICENSE-2.0
::
:: Unless required by applicable law or agreed to in writing, software
:: distributed under the License is distributed on an "AS IS" BASIS,
:: WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
:: See the License for the specific language governing permissions and
:: limitations under the License.

:: Unique hex string of length 20
@ECHO ================================================================================
@ECHO Tink Script ID: a2df9bf5c9dd6bad4494 (to quickly find the script from logs)
@ECHO ================================================================================

SETLOCAL ENABLEDELAYEDEXPANSION

SET CMAKE_BIN="C:\Program Files\CMake\bin\cmake.exe"
SET CTEST_BIN="C:\Program Files\CMake\bin\ctest.exe"
SET CTEST_OUTPUT_ON_FAILURE=1

IF EXIST %KOKORO_ARTIFACTS_DIR%\git\tink_cc (
  SET WORKSPACE_DIR=%KOKORO_ARTIFACTS_DIR%\git\tink_cc
) ELSE IF EXIST %KOKORO_ARTIFACTS_DIR%\github\tink_cc (
  SET WORKSPACE_DIR=%KOKORO_ARTIFACTS_DIR%\github\tink_cc
)

IF NOT EXIST "!WORKSPACE_DIR!" EXIT /B 1

@REM Build outside KOKORO_ARTIFACTS_DIR (T:\src) so Kokoro does not rsync
@REM multi-GB build outputs off the VM when the job ends.
MKDIR "%KOKORO_ARTIFACTS_DIR%\..\build"
CD /D "%KOKORO_ARTIFACTS_DIR%\..\build"
IF %errorlevel% neq 0 EXIT /B 1

@REM Kokoro Windows SSH sessions may not populate TEMP/TMP, causing
@REM GoogleTest's testing::TempDir() to fall back to \temp\.
IF NOT DEFINED TEMP (
  IF EXIST T:\tmp (
    SET TEMP=T:\tmp
  ) ELSE (
    MKDIR "%CD%\tmp"
    SET TEMP=%CD%\tmp
  )
)
IF NOT DEFINED TMP (
  SET TMP=!TEMP!
)

ECHO Configure started at %TIME%
%CMAKE_BIN% -G"Visual Studio 17 2022" -A x64 -S "!WORKSPACE_DIR!" -B . ^
  -DCMAKE_CXX_STANDARD_REQUIRED=ON ^
  -DCMAKE_CXX_STANDARD=17 ^
  -DCMAKE_C_FLAGS_INIT=/MP ^
  -DCMAKE_CXX_FLAGS_INIT=/MP ^
  -DTINK_BUILD_TESTS=ON
IF %errorlevel% neq 0 EXIT /B 1

ECHO Build started at %TIME%
%CMAKE_BIN% --build . --config Release -- ^
  /m:%NUMBER_OF_PROCESSORS% ^
  /p:UseMultiToolTask=true ^
  /p:EnforceProcessCountAcrossBuilds=true
IF %errorlevel% neq 0 EXIT /B 1

ECHO Tests started at %TIME%
%CTEST_BIN% -C Release --parallel %NUMBER_OF_PROCESSORS%
IF %errorlevel% neq 0 EXIT /B 1
ECHO Tests completed at %TIME%

EXIT /B 0
