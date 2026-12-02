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

# A bare Makefile to compile this example as an example and documentation of how
# to link against Tink.
#
# Should be kept as minimal as possible.

# Discover Tink and Abseil flags via pkg-config.
CXXFLAGS += -I.. `pkg-config --cflags tink-2 absl_absl_check absl_flags_parse` -std=c++17
LDLIBS   += `pkg-config --libs tink-2 absl_absl_check absl_flags_parse`

OBJECTS = mac_cli.o ../util/util.o
BINARY  = mac_cli

.PHONY: all
all: $(BINARY)

.PHONY: clean
clean:
	rm -f $(OBJECTS) $(BINARY)

$(BINARY): $(OBJECTS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $(OBJECTS) -o $@ $(LDLIBS)

# Already included by default in both GNU and BSD make, but kept for
# completeness of documentation.
.cc.o:
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@
