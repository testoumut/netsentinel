UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
    ifeq ($(origin CXX), default)
        CXX := clang++
    endif
    LIB_EXT := dylib
    SHARED_FLAGS := -dynamiclib -install_name @rpath/libnetsentinel_core.dylib
    ASAN_ENV := ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
else
    ifeq ($(origin CXX), default)
        CXX := g++
    endif
    LIB_EXT := so
    SHARED_FLAGS := -shared
    ASAN_ENV := ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
endif

CXXFLAGS := -std=c++20 -O3 -fPIC -Wall -Wextra -Werror
ASAN_FLAGS := -std=c++20 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer

TARGET := libnetsentinel_core.$(LIB_EXT)
TEST_BIN := test_native_core_asan

.PHONY: all test-asan clean

all: $(TARGET)

$(TARGET): netsentinel_core.cpp netsentinel_core.hpp
	$(CXX) $(CXXFLAGS) $(SHARED_FLAGS) -o $@ netsentinel_core.cpp

test-asan: netsentinel_core.cpp netsentinel_core.hpp test_native_core.cpp
	$(CXX) $(ASAN_FLAGS) -o $(TEST_BIN) netsentinel_core.cpp test_native_core.cpp
	$(ASAN_ENV) ./$(TEST_BIN)

clean:
	rm -rf libnetsentinel_core.dylib libnetsentinel_core.so *.o test_native_core test_native_core_asan *.dSYM
