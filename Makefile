TARGET := iphone:clang:latest:15.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = ioszoonmenu
ioszoonmenu_FILES = Tweak.x fishhook.c
ioszoonmenu_CFLAGS = -fno-objc-arc -O2 -fvisibility=hidden
ioszoonmenu_FRAMEWORKS = UIKit Foundation

include $(THEOS_MAKE_PATH)/library.mk
