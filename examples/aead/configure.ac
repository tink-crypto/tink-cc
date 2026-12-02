# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Minimal Autoconf configuration to build this example against an installed Tink
# using pkg-config. Requires autoconf-archive and pkg-config when running
# `autoreconf -fi` to generate `configure`.

AC_PREREQ([2.69])
AC_INIT([tink-aead-example], [1.0])
AM_INIT_AUTOMAKE([foreign subdir-objects -Wall -Werror])

AC_PROG_CXX
AX_CXX_COMPILE_STDCXX([17], [noext])
PKG_CHECK_MODULES([TINK], [tink-2 absl_absl_check absl_flags_parse])

AC_CONFIG_FILES([Makefile])
AC_OUTPUT
