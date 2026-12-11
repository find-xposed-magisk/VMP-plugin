#pragma once

#ifdef KOZCRC_X32
#define KOZCRC_ARCH_A "x32"
#define KOZCRC_ARCH_W L"x32"
#define KOZCRC_PLUGIN_NAME "KozCRC x32"
#define KOZCRC_WINDOW_TITLE "KozCRC x32"
#else
#define KOZCRC_ARCH_A "x64"
#define KOZCRC_ARCH_W L"x64"
#define KOZCRC_PLUGIN_NAME "KozCRC"
#define KOZCRC_WINDOW_TITLE "KozCRC x64"
#endif

#ifndef RC_INVOKED
#if defined(KOZCRC_X32) && defined(_WIN64)
#error The x32 build requires the x86 compiler environment.
#elif !defined(KOZCRC_X32) && !defined(_WIN64)
#error Select the x32 build or use the x64 compiler environment.
#endif
#endif
