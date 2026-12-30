part of cybersecurity_toolkit;

class BackendClient {
  static const int _maxAttempts = 3;
  static const List<Duration> _backoff = [
    Duration(seconds: 3),
    Duration(seconds: 7),
  ];

  static Future<http.Response> postWithRetry({
    required String url,
    required Map<String, dynamic> body,
    Duration timeout = const Duration(seconds: 45),
    void Function(int attempt, String msg)? onRetry,
  }) async {
    for (int i = 0; i < _maxAttempts; i++) {
      if (i > 0) {
        await Future.delayed(_backoff[i - 1]);
        onRetry?.call(i + 1, 'Retrying... (${i + 1}/$_maxAttempts)');
      }
      try {
        final response = await http
            .post(
              Uri.parse(url),
              headers: {'Content-Type': 'application/json'},
              body: json.encode(body),
            )
            .timeout(timeout);
        // 4xx — client error, don't retry
        if (response.statusCode < 500) return response;
        // 5xx — retry unless this is the last attempt
        if (i == _maxAttempts - 1) return response;
      } on SocketException {
        rethrow; // No network — surface immediately
      } on TimeoutException {
        if (i == _maxAttempts - 1) rethrow;
      }
    }
    throw Exception('Request failed after $_maxAttempts attempts');
  }

  static Future<http.Response> multipartPostWithRetry({
    required String url,
    required String fieldName,
    required File file,
    required String fileName,
    Duration timeout = const Duration(seconds: 90),
    void Function(int attempt, String msg)? onRetry,
  }) async {
    for (int i = 0; i < _maxAttempts; i++) {
      if (i > 0) {
        await Future.delayed(_backoff[i - 1]);
        onRetry?.call(i + 1, 'Waking EMBER2024 server... (${i + 1}/$_maxAttempts)');
      }
      try {
        final request = http.MultipartRequest('POST', Uri.parse(url));
        request.files.add(
          await http.MultipartFile.fromPath(
            fieldName,
            file.path,
            filename: fileName,
          ),
        );
        final streamed = await request.send().timeout(timeout);
        final response = await http.Response.fromStream(streamed).timeout(timeout);
        if (response.statusCode < 500) return response;
        if (i == _maxAttempts - 1) return response;
      } on SocketException {
        rethrow;
      } on TimeoutException {
        if (i == _maxAttempts - 1) rethrow;
      }
    }
    throw Exception('Upload request failed after $_maxAttempts attempts');
  }
}

class BackendSettings {
  static const String defaultUrl =
      'https://phishguard-ml-backend.onrender.com';
  static const String _preferenceKey = 'backend_url';

  static Future<String> getBaseUrl() async {
    final prefs = await SharedPreferences.getInstance();
    final saved = prefs.getString(_preferenceKey)?.trim() ?? '';
    final uri = Uri.tryParse(saved);
    final isAllowed = uri != null &&
        uri.scheme == 'https' &&
        uri.host.isNotEmpty &&
        !saved.contains('localhost') &&
        !saved.contains('127.0.0.1') &&
        !saved.contains('10.0.2.2') &&
        !saved.contains('ngrok');
    if (isAllowed) return saved;
    await prefs.setString(_preferenceKey, defaultUrl);
    return defaultUrl;
  }

  static Future<void> saveBaseUrl(String value) async {
    final uri = Uri.tryParse(value.trim());
    if (uri == null || uri.scheme != 'https' || uri.host.isEmpty) {
      throw const FormatException('A valid HTTPS backend address is required.');
    }
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_preferenceKey, value.trim());
  }

  static Future<void> reset() => saveBaseUrl(defaultUrl);
}

