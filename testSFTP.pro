QT += widgets

CONFIG += c++17

# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000    # disables all the APIs deprecated before Qt 6.0.0

SOURCES += \
    main.cpp \
    sftp.cpp \
    widget.cpp

HEADERS += \
    sftp.h \
    widget.h

FORMS += \
    widget.ui

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target

INCLUDEPATH += $$PWD/libssh2-1.11.1-build-output/include
LIBS += -L$$PWD/libssh2-1.11.1-build-output/lib \
        -lssh2

INCLUDEPATH += $$PWD/openssl-1.1.1w-build-output/include
LIBS += -L$$PWD/openssl-1.1.1w-build-output/lib \
        -lssl \
        -lcrypto \
        -lws2_32 \
        -lz
