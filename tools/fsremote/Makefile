CC ?= cc
CFLAGS ?= -O2 -g
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -DNBE_HOST_TEST -DBIS_CHUNK_SIZE=0x10000ULL
CPPFLAGS += -Isource -Ivendor/cheeky/source -Ivendor/cheeky/test/shim
SOURCES = server.c host_research.c source/research_protocol.c source/bis_read.c vendor/cheeky/source/net.c \
          vendor/cheeky/source/nbe_fmt.c vendor/cheeky/test/shim/shim.c

.PHONY: all test clean
all: build/integrated-host build/ftp-target-host

build/integrated-host: $(SOURCES)
	@mkdir -p build
	$(CC) -std=c11 -Wall -Wextra -Werror $(CPPFLAGS) $(CFLAGS) $(SOURCES) -pthread -o $@

FTP_SOURCES = test/ftp_compat/ftp_target_server.c test/ftp_compat/ftp_compat.c \
              source/ftp_sd.c source/bis_read.c vendor/cheeky/source/net.c \
              vendor/cheeky/source/nbe_fmt.c vendor/cheeky/test/shim/shim.c

build/ftp-target-host: $(FTP_SOURCES) source/ftp_sd.h
	@mkdir -p build
	$(CC) -std=c11 -Wall -Wextra -Werror -Itest/ftp_compat $(CPPFLAGS) $(CFLAGS) $(FTP_SOURCES) -pthread -o $@

test: all
	python3 test_host.py
	python3 test_ftp_target.py

clean:
	rm -rf build
