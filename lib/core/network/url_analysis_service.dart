part of cybersecurity_toolkit;

enum VirusTotalUrlStatus {
  success,
  missingApiKey,
  invalidApiKey,
  forbidden,
  rateLimited,
  notFound,
  analysisPending,
  noUsableAnalysis,
  timeout,
  networkError,
  malformedResponse,
  serviceError,
}

class VirusTotalUrlOutcome {
  final VirusTotalUrlStatus status;
  final Map<String, dynamic>? result;
  final String message;
  final int? httpStatus;

  const VirusTotalUrlOutcome({
    required this.status,
    required this.message,
    this.result,
    this.httpStatus,
  });

  bool get isSuccess =>
      status == VirusTotalUrlStatus.success && result != null;

  String get code {
    switch (status) {
      case VirusTotalUrlStatus.success:
        return 'success';
      case VirusTotalUrlStatus.missingApiKey:
        return 'missing_api_key';
      case VirusTotalUrlStatus.invalidApiKey:
        return 'invalid_api_key';
      case VirusTotalUrlStatus.forbidden:
        return 'forbidden';
      case VirusTotalUrlStatus.rateLimited:
        return 'rate_limited';
      case VirusTotalUrlStatus.notFound:
        return 'not_found';
      case VirusTotalUrlStatus.analysisPending:
        return 'analysis_pending';
      case VirusTotalUrlStatus.noUsableAnalysis:
        return 'no_usable_analysis';
      case VirusTotalUrlStatus.timeout:
        return 'timeout';
      case VirusTotalUrlStatus.networkError:
        return 'network_error';
      case VirusTotalUrlStatus.malformedResponse:
        return 'malformed_response';
      case VirusTotalUrlStatus.serviceError:
        return 'service_error';
    }
  }
}

class VirusTotalUrlClient {
  static const String _urlCollection =
      'https://www.virustotal.com/api/v3/urls';
  static const String _analysisCollection =
      'https://www.virustotal.com/api/v3/analyses';

  static Future<VirusTotalUrlOutcome> checkUrl({
    required String url,
    required String apiKey,
    void Function(String message)? onProgress,
  }) async {
    final normalizedKey = apiKey.trim();
    if (normalizedKey.isEmpty) {
      return const VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.missingApiKey,
        message: 'No VirusTotal API key is configured.',
      );
    }

    try {
      onProgress?.call('Checking VirusTotal reputation...');

      final urlId = base64UrlEncode(utf8.encode(url)).replaceAll('=', '');
      final existingResponse = await http.get(
        Uri.parse('$_urlCollection/$urlId'),
        headers: {'x-apikey': normalizedKey},
      ).timeout(const Duration(seconds: 20));

      debugPrint(
        '[VT DIRECT] Existing URL lookup status=${existingResponse.statusCode}',
      );

      if (existingResponse.statusCode == 200) {
        final parsed = _parseExistingUrlReport(existingResponse.body);
        if (parsed == null) {
          return const VirusTotalUrlOutcome(
            status: VirusTotalUrlStatus.malformedResponse,
            message: 'VirusTotal returned an unreadable URL report.',
            httpStatus: 200,
          );
        }

        if ((parsed['total'] as int? ?? 0) > 0) {
          return VirusTotalUrlOutcome(
            status: VirusTotalUrlStatus.success,
            message: 'VirusTotal returned an existing URL report.',
            result: parsed,
            httpStatus: 200,
          );
        }

        onProgress?.call('Submitting URL to VirusTotal...');
        return _submitAndPoll(
          url: url,
          apiKey: normalizedKey,
          onProgress: onProgress,
        );
      }

      if (existingResponse.statusCode == 404) {
        onProgress?.call('Submitting URL to VirusTotal...');
        return _submitAndPoll(
          url: url,
          apiKey: normalizedKey,
          onProgress: onProgress,
        );
      }

      return _outcomeForErrorResponse(
        response: existingResponse,
        stage: 'URL lookup',
      );
    } on TimeoutException {
      return const VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.timeout,
        message: 'VirusTotal did not respond before the request timed out.',
      );
    } on SocketException {
      return const VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.networkError,
        message: 'The device could not connect to VirusTotal.',
      );
    } on FormatException {
      return const VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.malformedResponse,
        message: 'VirusTotal returned an invalid JSON response.',
      );
    } catch (error) {
      debugPrint('[VT DIRECT] Unexpected error: $error');
      return VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.serviceError,
        message: 'VirusTotal URL analysis failed: $error',
      );
    }
  }

  static Future<VirusTotalUrlOutcome> _submitAndPoll({
    required String url,
    required String apiKey,
    void Function(String message)? onProgress,
  }) async {
    final submitResponse = await http.post(
      Uri.parse(_urlCollection),
      headers: {
        'x-apikey': apiKey,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: {'url': url},
    ).timeout(const Duration(seconds: 20));

    debugPrint(
      '[VT DIRECT] URL submission status=${submitResponse.statusCode}',
    );

    if (submitResponse.statusCode != 200 &&
        submitResponse.statusCode != 201) {
      return _outcomeForErrorResponse(
        response: submitResponse,
        stage: 'URL submission',
      );
    }

    final analysisId = _extractAnalysisId(submitResponse.body);
    if (analysisId == null || analysisId.isEmpty) {
      return const VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.malformedResponse,
        message: 'VirusTotal accepted the URL but returned no analysis ID.',
      );
    }

    const maxPollAttempts = 6;
    const pollInterval = Duration(seconds: 3);

    // A successful POST only means VirusTotal accepted the URL and returned
    // an analysis ID. The analysis can still be queued or in progress, so we
    // keep polling until the JSON status becomes "completed". The attempt
    // number is logged for debugging but is intentionally not shown in the UI.
    onProgress?.call('VirusTotal is analyzing this URL...');

    for (int attempt = 1; attempt <= maxPollAttempts; attempt++) {
      await Future.delayed(pollInterval);

      final analysisResponse = await http.get(
        Uri.parse('$_analysisCollection/$analysisId'),
        headers: {'x-apikey': apiKey},
      ).timeout(const Duration(seconds: 20));

      debugPrint(
        '[VT DIRECT] Analysis poll=$attempt/$maxPollAttempts '
        'httpStatus=${analysisResponse.statusCode}',
      );

      if (analysisResponse.statusCode != 200) {
        return _outcomeForErrorResponse(
          response: analysisResponse,
          stage: 'Analysis lookup',
        );
      }

      final analysis = _parseAnalysisReport(analysisResponse.body);
      if (analysis == null) {
        return const VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.malformedResponse,
          message: 'VirusTotal returned an unreadable analysis response.',
          httpStatus: 200,
        );
      }

      final status = analysis['status']?.toString();
      final result = analysis['result'];

      debugPrint(
        '[VT DIRECT] Analysis poll=$attempt/$maxPollAttempts '
        'analysisStatus=$status',
      );

      if (status == 'completed') {
        if (result is Map<String, dynamic> &&
            (result['total'] as int? ?? 0) > 0) {
          return VirusTotalUrlOutcome(
            status: VirusTotalUrlStatus.success,
            message: 'VirusTotal completed a fresh URL analysis.',
            result: result,
            httpStatus: 200,
          );
        }

        return const VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.noUsableAnalysis,
          message:
              'VirusTotal completed the analysis but returned no usable vendor results.',
          httpStatus: 200,
        );
      }
    }

    return const VirusTotalUrlOutcome(
      status: VirusTotalUrlStatus.analysisPending,
      message:
          'VirusTotal accepted the URL, but the analysis was still pending.',
      httpStatus: 200,
    );
  }

  static VirusTotalUrlOutcome _outcomeForErrorResponse({
    required http.Response response,
    required String stage,
  }) {
    final errorMessage = _extractErrorMessage(response.body);

    switch (response.statusCode) {
      case 401:
        return VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.invalidApiKey,
          message:
              'VirusTotal rejected the API key${errorMessage == null ? '.' : ': $errorMessage'}',
          httpStatus: response.statusCode,
        );
      case 403:
        return VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.forbidden,
          message:
              'VirusTotal denied access${errorMessage == null ? '.' : ': $errorMessage'}',
          httpStatus: response.statusCode,
        );
      case 404:
        return VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.notFound,
          message: 'VirusTotal does not have a report for this URL.',
          httpStatus: response.statusCode,
        );
      case 429:
        final retryAfter = response.headers['retry-after'];
        return VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.rateLimited,
          message: retryAfter == null
              ? 'VirusTotal rate limit or quota was reached.'
              : 'VirusTotal rate limit was reached. Retry after $retryAfter seconds.',
          httpStatus: response.statusCode,
        );
      default:
        return VirusTotalUrlOutcome(
          status: VirusTotalUrlStatus.serviceError,
          message:
              '$stage failed with HTTP ${response.statusCode}${errorMessage == null ? '.' : ': $errorMessage'}',
          httpStatus: response.statusCode,
        );
    }
  }

  static Map<String, dynamic>? _parseExistingUrlReport(String body) {
    final root = _decodeMap(body);
    if (root == null) return null;

    final data = _asMap(root['data']);
    final attributes = _asMap(data['attributes']);
    final stats = _asMap(attributes['last_analysis_stats']);
    final results = _asMap(attributes['last_analysis_results']);

    return _buildResult(stats: stats, results: results);
  }

  static Map<String, dynamic>? _parseAnalysisReport(String body) {
    final root = _decodeMap(body);
    if (root == null) return null;

    final data = _asMap(root['data']);
    final attributes = _asMap(data['attributes']);
    final stats = _asMap(attributes['stats']);
    final results = _asMap(attributes['results']);

    return {
      'status': attributes['status'],
      'result': _buildResult(stats: stats, results: results),
    };
  }

  static Map<String, dynamic> _buildResult({
    required Map<String, dynamic> stats,
    required Map<String, dynamic> results,
  }) {
    final malicious = _toInt(stats['malicious']);
    final suspicious = _toInt(stats['suspicious']);
    final harmless = _toInt(stats['harmless']);
    final undetected = _toInt(stats['undetected']);
    final total = malicious + suspicious + harmless + undetected;

    final flaggedVendors = <Map<String, dynamic>>[];
    for (final entry in results.entries) {
      final vendorResult = _asMap(entry.value);
      final category = vendorResult['category']?.toString();
      if (category == 'malicious' || category == 'suspicious') {
        flaggedVendors.add({
          'vendor': entry.key,
          'category': category,
          'result': vendorResult['result']?.toString() ?? category,
        });
      }
    }

    return {
      'malicious': malicious,
      'suspicious': suspicious,
      'harmless': harmless,
      'undetected': undetected,
      'total': total,
      'detection_rate': '${malicious + suspicious}/$total',
      'flagged_vendors': flaggedVendors,
    };
  }

  static String? _extractAnalysisId(String body) {
    final root = _decodeMap(body);
    if (root == null) return null;
    final data = _asMap(root['data']);
    return data['id']?.toString();
  }

  static String? _extractErrorMessage(String body) {
    try {
      final root = _decodeMap(body);
      if (root == null) return null;
      final error = _asMap(root['error']);
      final code = error['code']?.toString();
      final message = error['message']?.toString();
      if (code == null && message == null) return null;
      if (code == null) return message;
      if (message == null) return code;
      return '$code: $message';
    } catch (_) {
      return null;
    }
  }

  static Map<String, dynamic>? _decodeMap(String body) {
    final decoded = json.decode(body);
    if (decoded is! Map) return null;
    return decoded.map(
      (key, value) => MapEntry(key.toString(), value),
    );
  }

  static Map<String, dynamic> _asMap(dynamic value) {
    if (value is! Map) return <String, dynamic>{};
    return value.map(
      (key, nestedValue) => MapEntry(key.toString(), nestedValue),
    );
  }

  static int _toInt(dynamic value) {
    if (value is num) return value.toInt();
    return int.tryParse(value?.toString() ?? '') ?? 0;
  }
}

class UrlAnalysisService {
  static Future<Map<String, dynamic>> analyze({
    required String url,
    required String? virusTotalApiKey,
    void Function(String message)? onProgress,
  }) async {
    final key = virusTotalApiKey?.trim() ?? '';

    VirusTotalUrlOutcome vtOutcome;
    if (key.isEmpty) {
      vtOutcome = const VirusTotalUrlOutcome(
        status: VirusTotalUrlStatus.missingApiKey,
        message:
            'No VirusTotal API key is configured. Add your API key in Settings to scan URLs.',
      );
    } else {
      vtOutcome = await VirusTotalUrlClient.checkUrl(
        url: url,
        apiKey: key,
        onProgress: onProgress,
      );
    }

    if (vtOutcome.isSuccess) {
      return _buildVirusTotalResponse(
        url: url,
        vtResult: vtOutcome.result!,
      );
    }

    return _buildUnavailableResponse(
      url: url,
      vtOutcome: vtOutcome,
    );
  }

  static Map<String, dynamic> _buildVirusTotalResponse({
    required String url,
    required Map<String, dynamic> vtResult,
  }) {
    final malicious = vtResult['malicious'] as int? ?? 0;
    final suspicious = vtResult['suspicious'] as int? ?? 0;
    final total = vtResult['total'] as int? ?? 0;
    final flagged = malicious + suspicious;

    String verdict;
    String details;

    if (flagged >= 3) {
      verdict = 'Malicious';
      details = '$flagged out of $total security vendors flagged this URL.';
    } else if (flagged >= 1) {
      verdict = 'Suspicious';
      details = '$flagged out of $total security vendors flagged this URL.';
    } else if (total > 0) {
      verdict = 'Safe';
      details = 'No threats were detected by $total security vendors.';
    } else {
      verdict = 'Unknown';
      details = 'VirusTotal returned no usable vendor results.';
    }

    return {
      'url': url,
      'verdict': verdict,
      'confidence': 1.0,
      'vt_result': vtResult,
      'ml_result': null,
      'method_used': 'VirusTotal',
      'details': details,
      'vt_status': 'success',
      'vt_message': 'VirusTotal was queried directly from this device.',
    };
  }

  static Map<String, dynamic> _buildUnavailableResponse({
    required String url,
    required VirusTotalUrlOutcome vtOutcome,
  }) {
    return {
      'url': url,
      'verdict': 'Unverified',
      'confidence': 0.0,
      'vt_result': null,
      'ml_result': null,
      'method_used': 'VirusTotal (Unavailable)',
      'vt_status': vtOutcome.code,
      'vt_message': vtOutcome.message,
      'details':
          '${vtOutcome.message}\n\n'
          'URL checks use VirusTotal directly from this device. '
          'No URL verdict could be confirmed. '
          '(EMBER2024 Layer 2 static analysis is used for file/attachment scanning.)',
    };
  }
}
