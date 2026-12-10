## Process this file with automake to produce Makefile.in

licdir = $(libdir)
lic_DATA = LICENSE

SUBDIRS	= src
DIST_SUBDIRS = src

dist-gzip: distdir
	tardir=$(distdir) && $(am__tar) | $(GZIP) $(GZIP_ENV) -c >$(distdir).tar.gz
	$(am__post_remove_distdir)

EXTRA_DIST = \
	README* \
	ChangeLog \
	bootstrap.sh \
	LICENSE \
	CMakeLists.txt \
	cmake_uninstall.cmake.in \
	cmake_check_interference_sizes.cmake

DISTCLEANFILES = \
        _configs.sed
