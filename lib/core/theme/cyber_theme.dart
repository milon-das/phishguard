part of cybersecurity_toolkit;

class CyberPalette {
  static const Color background = Color(0xFF050B14);
  static const Color backgroundAlt = Color(0xFF071321);
  static const Color surface = Color(0xFF0E1A29);
  static const Color surfaceAlt = Color(0xFF122337);
  static const Color surfaceRaised = Color(0xFF163149);
  static const Color outline = Color(0xFF21435A);
  static const Color accent = Color(0xFF25D6B5);
  static const Color accentSoft = Color(0xFF7DEAD7);
  static const Color cyan = Color(0xFF4AC7FF);
  static const Color purple = Color(0xFF9A86FF);
  static const Color amber = Color(0xFFFFB454);
  static const Color success = Color(0xFF43D69A);
  static const Color danger = Color(0xFFFF637D);
  static const Color textPrimary = Color(0xFFF3F8FC);
  static const Color textSecondary = Color(0xFF9EB1C4);
}

class CyberTheme {
  static ThemeData get dark {
    const colorScheme = ColorScheme.dark(
      primary: CyberPalette.accent,
      onPrimary: Color(0xFF002A22),
      secondary: CyberPalette.cyan,
      onSecondary: Color(0xFF001E2B),
      surface: CyberPalette.surface,
      onSurface: CyberPalette.textPrimary,
      error: CyberPalette.danger,
      onError: Colors.white,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: colorScheme,
      scaffoldBackgroundColor: CyberPalette.background,
      canvasColor: CyberPalette.background,
      dividerColor: CyberPalette.outline.withOpacity(0.55),
      splashColor: CyberPalette.accent.withOpacity(0.10),
      highlightColor: CyberPalette.accent.withOpacity(0.06),
      appBarTheme: const AppBarTheme(
        elevation: 0,
        centerTitle: false,
        backgroundColor: CyberPalette.surface,
        foregroundColor: CyberPalette.textPrimary,
        surfaceTintColor: Colors.transparent,
        systemOverlayStyle: SystemUiOverlayStyle(
          statusBarColor: Colors.transparent,
          statusBarIconBrightness: Brightness.light,
          systemNavigationBarColor: CyberPalette.background,
          systemNavigationBarIconBrightness: Brightness.light,
        ),
        titleTextStyle: TextStyle(
          color: CyberPalette.textPrimary,
          fontSize: 20,
          fontWeight: FontWeight.w600,
          letterSpacing: 0.1,
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: CyberPalette.surface,
        hintStyle: const TextStyle(color: CyberPalette.textSecondary),
        labelStyle: const TextStyle(color: CyberPalette.textSecondary),
        prefixIconColor: CyberPalette.textSecondary,
        suffixIconColor: CyberPalette.textSecondary,
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 16),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide.none,
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide(color: CyberPalette.outline.withOpacity(0.65)),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: CyberPalette.accent, width: 1.5),
        ),
        errorBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: CyberPalette.danger),
        ),
      ),
      elevatedButtonTheme: ElevatedButtonThemeData(
        style: ElevatedButton.styleFrom(
          elevation: 0,
          backgroundColor: CyberPalette.accent,
          foregroundColor: const Color(0xFF002A22),
          disabledBackgroundColor: CyberPalette.surfaceAlt,
          disabledForegroundColor: CyberPalette.textSecondary,
          minimumSize: const Size(48, 52),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
          ),
          textStyle: const TextStyle(
            fontSize: 15,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.1,
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: CyberPalette.textPrimary,
          minimumSize: const Size(48, 50),
          side: BorderSide(color: CyberPalette.outline.withOpacity(0.9)),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: CyberPalette.accentSoft,
          minimumSize: const Size(48, 48),
        ),
      ),
      iconButtonTheme: IconButtonThemeData(
        style: IconButton.styleFrom(
          foregroundColor: CyberPalette.textPrimary,
          minimumSize: const Size(48, 48),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
        backgroundColor: CyberPalette.surfaceRaised,
        contentTextStyle: const TextStyle(color: CyberPalette.textPrimary),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      ),
      progressIndicatorTheme: const ProgressIndicatorThemeData(
        color: CyberPalette.accent,
        linearTrackColor: CyberPalette.surfaceAlt,
        circularTrackColor: CyberPalette.surfaceAlt,
      ),
    );
  }
}

/// Resilient HTTP client for Cybersecurity Toolkit backend requests.
///
/// Automatically retries up to 3 times with exponential backoff on transient
/// failures (5xx errors, timeouts). Never retries [SocketException] (no
/// network) or 4xx responses (client errors).
