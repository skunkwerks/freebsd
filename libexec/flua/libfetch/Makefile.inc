.PATH:		${.PARSEDIR}
SRCS+=		lfetch.c
LIBADD+=	fetch
CFLAGS+=	-I${SRCTOP}/lib/libfetch
