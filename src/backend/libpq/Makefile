#-------------------------------------------------------------------------
#
# Makefile--
#    Makefile for libpq subsystem (backend half of libpq interface)
#
# IDENTIFICATION
#    src/backend/libpq/Makefile
#
#-------------------------------------------------------------------------

subdir = src/backend/libpq
top_builddir = ../../..
include $(top_builddir)/src/Makefile.global

# Workload identity support (optional - comment out to build without these dependencies)
ifeq ($(with_workload_identity), yes)
# Try to use pkg-config to find libraries, fall back to standard paths
JANSSON_CFLAGS := $(shell pkg-config --cflags jansson 2>/dev/null || echo "")
JANSSON_LIBS := $(shell pkg-config --libs jansson 2>/dev/null || echo "-ljansson")
LIBJWT_CFLAGS := $(shell pkg-config --cflags libjwt 2>/dev/null || echo "")
LIBJWT_LIBS := $(shell pkg-config --libs libjwt 2>/dev/null || echo "-ljwt")
LIBCURL_CFLAGS := $(shell pkg-config --cflags libcurl 2>/dev/null || echo "")
LIBCURL_LIBS := $(shell pkg-config --libs libcurl 2>/dev/null || echo "-lcurl")

override CPPFLAGS := $(JANSSON_CFLAGS) $(LIBJWT_CFLAGS) $(LIBCURL_CFLAGS) -DUSE_WORKLOAD_IDENTITY $(CPPFLAGS)
SHLIB_LINK += $(JANSSON_LIBS) $(LIBJWT_LIBS) $(LIBCURL_LIBS)
endif

# be-fsstubs is here for historical reasons, probably belongs elsewhere

OBJS = \
	auth-oauth.o \
	auth-sasl.o \
	auth-scram.o \
	auth.o \
	be-fsstubs.o \
	be-secure-common.o \
	be-secure.o \
	crypt.o \
	hba.o \
	ifaddr.o \
	pqcomm.o \
	pqformat.o \
	pqmq.o \
	pqsignal.o

ifeq ($(with_workload_identity), yes)
OBJS += auth-workload-identity.o workload_identity_token.o
endif

ifeq ($(with_ssl),openssl)
OBJS += be-secure-openssl.o
endif

ifeq ($(with_gssapi),yes)
OBJS += be-gssapi-common.o be-secure-gssapi.o
endif

include $(top_srcdir)/src/backend/common.mk
