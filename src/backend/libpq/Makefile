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
ifdef USE_WORKLOAD_IDENTITY
override CPPFLAGS := -I/opt/homebrew/opt/jansson/include -I/opt/homebrew/opt/libjwt/include -DUSE_WORKLOAD_IDENTITY $(CPPFLAGS)
SHLIB_LINK += -L/opt/homebrew/opt/jansson/lib -L/opt/homebrew/opt/libjwt/lib -ljansson -ljwt -lcurl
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

ifdef USE_WORKLOAD_IDENTITY
OBJS += auth-workload-identity.o workload_identity_token.o
endif

ifeq ($(with_ssl),openssl)
OBJS += be-secure-openssl.o
endif

ifeq ($(with_gssapi),yes)
OBJS += be-gssapi-common.o be-secure-gssapi.o
endif

include $(top_srcdir)/src/backend/common.mk
