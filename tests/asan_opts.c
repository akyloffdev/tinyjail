#if defined(__SANITIZE_ADDRESS__)
#define TJ_HAS_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define TJ_HAS_ASAN 1
#endif
#endif

#if defined(TJ_HAS_ASAN) && !defined(_MSC_VER)
const char *__asan_default_options(void);
const char *__asan_default_options(void) { return "detect_leaks=0"; }
#else
typedef int tj_asan_opts_unused_t;
#endif
