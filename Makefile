LIBEXT=$(shell r2 -HR2_LIBEXT)
CFLAGS+=$(shell pkg-config --cflags r_fs)
LDFLAGS+=$(shell pkg-config --libs r_fs)
R2_USER_PLUGINS=$(shell r2 -HR2_USER_PLUGINS)
LITTLEFS_VERSION=$(shell git -C littlefs describe --tags || echo "unknown")

CFLAGS+= -D LITTLEFS_VERSION=\"$(LITTLEFS_VERSION)\" \
	 -D LFS_NAME_MAX=255 \
	 -I./src -I./littlefs \
	 -fPIC

DLIB := fs-littlefs.$(LIBEXT)
OBJS := src/fs-littlefs.o \
     littlefs/lfs.o \
     littlefs/lfs_util.o

ifdef SANITIZE
$(info AddressSanitizer enabled)
CFLAGS+= -fsanitize=address,undefined -g -O0 -fno-omit-frame-pointer
LDFLAGS+= -fsanitize=address,undefined
else
$(info Normal build)
CFLAGS+= -g -O0
endif

all: $(DLIB) compile_flags.txt

$(DLIB): $(OBJS)
	$(CC) $(LDFLAGS) -shared -fPIC -o $(DLIB) $(OBJS)

clean:
	rm -f $(OBJS)
	rm -f $(DLIB)
	rm -f compile_flags.txt

user-install install: $(DLIB)
	mkdir -p $(R2_USER_PLUGINS)
	cp -f $(DLIB) $(R2_USER_PLUGINS)

user-uninstall uninstall:
	rm -f $(R2_USER_PLUGINS)/$(DLIB)

test: $(DLIB)
	#r2 -i ./fs-littlefs.so -c 'm /mnt littlefs 0; mn; mc /mnt/style.css' test/bins/fs/littlefs.img
	r2r -u test/db/extras/littlefs_plugin

compile_flags.txt:
	touch $@
	echo "-Wall" >> $@
	echo "-I$(shell r2 -H R2_INCDIR)/sdb" >> $@
	echo "-I$(shell r2 -H R2_INCDIR)" >> $@
	echo "-L$(shell r2 -H R2_LIBDIR)" >> $@
	echo "-I./src" >> $@
	echo "-I./littlefs" >> $@

.PHONY: clean user-install install user-uninstall uninstall test
