part of cybersecurity_toolkit;

const int _airShareProtocolVersion = 2;
const int _airShareChunkSize = 256 * 1024;
const int _airShareMaxFrameSize = _airShareChunkSize + 4096;
const int _airShareControlFrame = 1;
const int _airShareDataFrame = 2;
const String _airShareQrPrefix = 'cybersecurity-toolkit-share:v2:';
const String _airShareLegacyQrPrefix = 'phishguard-share:v2:';
const Duration _airShareSessionLifetime = Duration(minutes: 10);

final math.Random _airSecureRandom = math.Random.secure();
final Cipher _airShareCipher = Chacha20.poly1305Aead();

enum _AirShareMode { send, receive }

class _AirShareInvitation {
  final String sessionId;
  final String host;
  final int port;
  final String token;
  final Uint8List keyBytes;
  final String fileName;
  final int fileSize;
  final String sha256Hash;
  final DateTime expiresAt;

  const _AirShareInvitation({
    required this.sessionId,
    required this.host,
    required this.port,
    required this.token,
    required this.keyBytes,
    required this.fileName,
    required this.fileSize,
    required this.sha256Hash,
    required this.expiresAt,
  });

  String encode() {
    final payload = <String, dynamic>{
      'v': _airShareProtocolVersion,
      'i': sessionId,
      'h': host,
      'p': port,
      't': token,
      'k': _airBase64UrlEncode(keyBytes),
      'n': fileName,
      's': fileSize,
      'd': sha256Hash,
      'e': expiresAt.millisecondsSinceEpoch,
    };
    return '$_airShareQrPrefix${_airBase64UrlEncode(utf8.encode(json.encode(payload)))}';
  }

  static _AirShareInvitation parse(String raw) {
    final value = raw.trim();
    if (!value.startsWith(_airShareQrPrefix)) {
      throw const FormatException(
          'This is not a Cybersecurity Toolkit File Share code.');
    }

    final encoded = value.substring(_airShareQrPrefix.length);
    final decoded = utf8.decode(_airBase64UrlDecode(encoded));
    final dynamic parsed = json.decode(decoded);
    if (parsed is! Map) {
      throw const FormatException('The pairing code is not valid.');
    }
    final map = Map<String, dynamic>.from(parsed);

    final version = map['v'];
    final sessionId = map['i'];
    final host = map['h'];
    final port = map['p'];
    final token = map['t'];
    final key = map['k'];
    final fileName = map['n'];
    final fileSize = map['s'];
    final hash = map['d'];
    final expiry = map['e'];

    if (version != _airShareProtocolVersion ||
        sessionId is! String ||
        sessionId.length < 8 ||
        host is! String ||
        !_airIsPrivateIpv4(host) ||
        port is! int ||
        port < 1024 ||
        port > 65535 ||
        token is! String ||
        token.length < 16 ||
        key is! String ||
        fileName is! String ||
        fileName.trim().isEmpty ||
        fileSize is! int ||
        fileSize < 0 ||
        hash is! String ||
        !RegExp(r'^[a-fA-F0-9]{64}$').hasMatch(hash) ||
        expiry is! int) {
      throw const FormatException('The pairing code is incomplete or invalid.');
    }

    final keyBytes = _airBase64UrlDecode(key);
    if (keyBytes.length != 32) {
      throw const FormatException('The pairing key is invalid.');
    }

    final expiresAt = DateTime.fromMillisecondsSinceEpoch(expiry);
    if (DateTime.now().isAfter(expiresAt.add(const Duration(seconds: 20)))) {
      throw const FormatException('This File Share session has expired.');
    }

    return _AirShareInvitation(
      sessionId: sessionId,
      host: host,
      port: port,
      token: token,
      keyBytes: keyBytes,
      fileName: _airSafeFileName(fileName),
      fileSize: fileSize,
      sha256Hash: hash.toLowerCase(),
      expiresAt: expiresAt,
    );
  }
}

class _AirShareFrame {
  final int type;
  final Uint8List payload;

  const _AirShareFrame(this.type, this.payload);
}

class _AirSocketReader {
  final Queue<Uint8List> _chunks = ListQueue<Uint8List>();
  late final StreamSubscription<List<int>> _subscription;
  int _available = 0;
  int _headOffset = 0;
  bool _done = false;
  Object? _error;
  Completer<void>? _waiter;

  _AirSocketReader(Socket socket) {
    _subscription = socket.listen(
      _onData,
      onError: _onError,
      onDone: _onDone,
      cancelOnError: false,
    );
  }

  void _onData(List<int> data) {
    if (data.isEmpty) return;
    _chunks.add(Uint8List.fromList(data));
    _available += data.length;
    _wake();
  }

  void _onError(Object error, StackTrace stackTrace) {
    _error = error;
    _wake();
  }

  void _onDone() {
    _done = true;
    _wake();
  }

  void _wake() {
    final waiter = _waiter;
    _waiter = null;
    if (waiter != null && !waiter.isCompleted) {
      waiter.complete();
    }
  }

  Future<Uint8List> readExactly(int count) async {
    if (count < 0) throw ArgumentError.value(count, 'count');
    while (_available < count) {
      if (_error != null) {
        throw SocketException('The local connection failed: $_error');
      }
      if (_done) {
        throw const SocketException('The other device closed the connection.');
      }
      _waiter ??= Completer<void>();
      await _waiter!.future;
    }

    final output = Uint8List(count);
    int outputOffset = 0;
    while (outputOffset < count) {
      final head = _chunks.first;
      final remainingInHead = head.length - _headOffset;
      final copyCount = math.min(count - outputOffset, remainingInHead);
      output.setRange(
        outputOffset,
        outputOffset + copyCount,
        head,
        _headOffset,
      );
      outputOffset += copyCount;
      _headOffset += copyCount;
      _available -= copyCount;

      if (_headOffset == head.length) {
        _chunks.removeFirst();
        _headOffset = 0;
      }
    }
    return output;
  }

  Future<_AirShareFrame> readFrame() async {
    final lengthBytes = await readExactly(4);
    final length = ByteData.sublistView(lengthBytes).getUint32(0, Endian.big);
    if (length < 1 || length > _airShareMaxFrameSize) {
      throw const FormatException('The other device sent an invalid frame.');
    }
    final body = await readExactly(length);
    return _AirShareFrame(body[0], Uint8List.sublistView(body, 1));
  }

  Future<void> dispose() => _subscription.cancel();
}

class _AirSha256Accumulator {
  final Completer<Digest> _completer = Completer<Digest>();
  late final ByteConversionSink _sink;
  bool _closed = false;

  _AirSha256Accumulator() {
    _sink = sha256.startChunkedConversion(
      ChunkedConversionSink<Digest>.withCallback((digests) {
        if (!_completer.isCompleted) {
          _completer.complete(digests.single);
        }
      }),
    );
  }

  void add(List<int> bytes) {
    if (_closed) throw StateError('SHA-256 accumulator is already closed.');
    _sink.add(bytes);
  }

  Future<String> close() async {
    if (!_closed) {
      _closed = true;
      _sink.close();
    }
    return (await _completer.future).toString();
  }
}

Future<String> _airHashFile(
  File file, {
  void Function(double progress)? onProgress,
}) async {
  final total = await file.length();
  final accumulator = _AirSha256Accumulator();
  int processed = 0;
  await for (final chunk in file.openRead()) {
    accumulator.add(chunk);
    processed += chunk.length;
    if (total > 0) onProgress?.call(processed / total);
  }
  if (total == 0) onProgress?.call(1);
  return accumulator.close();
}

Uint8List _airRandomBytes(int length) {
  return Uint8List.fromList(
    List<int>.generate(length, (_) => _airSecureRandom.nextInt(256)),
  );
}

String _airBase64UrlEncode(List<int> bytes) {
  return base64Url.encode(bytes).replaceAll('=', '');
}

Uint8List _airBase64UrlDecode(String value) {
  final padding = (4 - value.length % 4) % 4;
  final suffix = List<String>.filled(padding, '=').join();
  return Uint8List.fromList(base64Url.decode('$value$suffix'));
}

bool _airIsPrivateIpv4(String value) {
  final address = InternetAddress.tryParse(value);
  if (address == null || address.type != InternetAddressType.IPv4) return false;
  final bytes = address.rawAddress;
  if (bytes.length != 4) return false;
  final a = bytes[0];
  final b = bytes[1];
  return a == 10 ||
      (a == 172 && b >= 16 && b <= 31) ||
      (a == 192 && b == 168) ||
      (a == 169 && b == 254);
}

Future<String?> _airFindPrivateIpv4() async {
  try {
    final wifiIp = await NetworkInfo().getWifiIP();
    if (wifiIp != null && _airIsPrivateIpv4(wifiIp)) return wifiIp;
  } catch (_) {
    // Fall back to interface inspection below.
  }

  try {
    final interfaces = await NetworkInterface.list(
      type: InternetAddressType.IPv4,
      includeLoopback: false,
      includeLinkLocal: true,
    );
    final candidates = <MapEntry<int, String>>[];
    for (final interface in interfaces) {
      final name = interface.name.toLowerCase();
      if (name.contains('tun') ||
          name.contains('vpn') ||
          name.contains('rmnet') ||
          name.contains('ccmni') ||
          name.contains('pdp')) {
        continue;
      }
      for (final address in interface.addresses) {
        if (!_airIsPrivateIpv4(address.address)) continue;
        int score = 10;
        if (name.contains('wlan') ||
            name.contains('wifi') ||
            name.startsWith('ap') ||
            name.contains('hotspot')) {
          score += 100;
        } else if (name.contains('eth')) {
          score += 40;
        }
        if (address.address.startsWith('169.254.')) score -= 20;
        candidates.add(MapEntry<int, String>(score, address.address));
      }
    }
    candidates.sort((a, b) => b.key.compareTo(a.key));
    if (candidates.isNotEmpty) return candidates.first.value;
  } catch (_) {
    return null;
  }
  return null;
}

String _airSafeFileName(String input) {
  String name = input
      .split(RegExp(r'[/\\]'))
      .last
      .replaceAll(RegExp(r'[<>:"/\\|?*\x00-\x1F]'), '_')
      .trim();
  name = name.replaceAll(RegExp(r'^\.+'), '');
  if (name.isEmpty) name = 'received_file';
  if (name.length > 180) {
    final dot = name.lastIndexOf('.');
    final extension =
        dot > 0 && name.length - dot <= 20 ? name.substring(dot) : '';
    final stemLength = 180 - extension.length;
    name = '${name.substring(0, stemLength)}$extension';
  }
  return name;
}

String _airFormatBytes(int bytes) {
  if (bytes < 1024) return '$bytes B';
  final kb = bytes / 1024;
  if (kb < 1024) return '${kb.toStringAsFixed(kb >= 100 ? 0 : 1)} KB';
  final mb = kb / 1024;
  if (mb < 1024) return '${mb.toStringAsFixed(mb >= 100 ? 0 : 1)} MB';
  final gb = mb / 1024;
  return '${gb.toStringAsFixed(gb >= 100 ? 0 : 2)} GB';
}

String _airFormatSpeed(double bytesPerSecond) {
  if (!bytesPerSecond.isFinite || bytesPerSecond <= 0) return '0 MB/s';
  return '${(bytesPerSecond / 1024 / 1024).toStringAsFixed(1)} MB/s';
}

String _airFormatDuration(Duration duration) {
  if (duration.inSeconds < 60) return '${duration.inSeconds}s';
  final minutes = duration.inMinutes;
  final seconds = duration.inSeconds.remainder(60);
  return '${minutes}m ${seconds}s';
}

String _airApprovalCode(
  Uint8List keyBytes,
  Uint8List receiverNonce,
  String sessionId,
) {
  final digest = sha256.convert(<int>[
    ...keyBytes,
    ...receiverNonce,
    ...utf8.encode(sessionId),
  ]);
  final firstFour = Uint8List.fromList(digest.bytes.take(4).toList());
  final number = ByteData.sublistView(firstFour).getUint32(0, Endian.big);
  return (number % 1000000).toString().padLeft(6, '0');
}

Uint8List _airNonce(Uint8List prefix, int sequence) {
  if (prefix.length != 4) throw ArgumentError('Nonce prefix must be 4 bytes.');
  final nonce = Uint8List(12);
  nonce.setRange(0, 4, prefix);
  ByteData.sublistView(nonce).setUint64(4, sequence, Endian.big);
  return nonce;
}

List<int> _airAad(String sessionId, int sequence, int plainLength) {
  return utf8.encode('$sessionId:$sequence:$plainLength');
}

void _airAddFrame(Socket socket, int type, List<int> payload) {
  final header = ByteData(5)
    ..setUint32(0, payload.length + 1, Endian.big)
    ..setUint8(4, type);
  socket.add(header.buffer.asUint8List());
  if (payload.isNotEmpty) socket.add(payload);
}

Future<void> _airSendControl(
  Socket socket,
  Map<String, dynamic> data,
) async {
  _airAddFrame(socket, _airShareControlFrame, utf8.encode(json.encode(data)));
  await socket.flush();
}

dynamic _airCanonicalJsonValue(dynamic value) {
  if (value is Map) {
    final keys = value.keys.map((key) => key.toString()).toList()..sort();
    return <String, dynamic>{
      for (final key in keys) key: _airCanonicalJsonValue(value[key]),
    };
  }
  if (value is List) {
    return value.map(_airCanonicalJsonValue).toList(growable: false);
  }
  return value;
}

List<int> _airControlMacKey(Uint8List sessionKey) {
  return Hmac(sha256, sessionKey)
      .convert(utf8.encode('CybersecurityToolkit/FileShare/Control/v2'))
      .bytes;
}

String _airControlMac(
  Uint8List sessionKey,
  Map<String, dynamic> data,
) {
  final unsigned = Map<String, dynamic>.from(data)..remove('auth');
  final canonical = json.encode(_airCanonicalJsonValue(unsigned));
  return Hmac(sha256, _airControlMacKey(sessionKey))
      .convert(utf8.encode(canonical))
      .toString();
}

bool _airConstantTimeTextEquals(String left, String right) {
  final a = utf8.encode(left);
  final b = utf8.encode(right);
  int difference = a.length ^ b.length;
  final length = math.max(a.length, b.length);
  for (int index = 0; index < length; index++) {
    final av = index < a.length ? a[index] : 0;
    final bv = index < b.length ? b[index] : 0;
    difference |= av ^ bv;
  }
  return difference == 0;
}

Future<void> _airSendAuthenticatedControl(
  Socket socket,
  Uint8List sessionKey,
  Map<String, dynamic> data,
) async {
  final signed = Map<String, dynamic>.from(data);
  signed['auth'] = _airControlMac(sessionKey, signed);
  await _airSendControl(socket, signed);
}

Map<String, dynamic> _airDecodeControl(_AirShareFrame frame) {
  if (frame.type != _airShareControlFrame) {
    throw const FormatException('Expected a control message.');
  }
  final dynamic decoded = json.decode(utf8.decode(frame.payload));
  if (decoded is! Map) throw const FormatException('Invalid control message.');
  return Map<String, dynamic>.from(decoded);
}

Map<String, dynamic> _airDecodeAuthenticatedControl(
  _AirShareFrame frame,
  Uint8List sessionKey,
) {
  final decoded = _airDecodeControl(frame);
  final receivedAuth = decoded['auth'];
  if (receivedAuth is! String ||
      receivedAuth.length != 64 ||
      !_airConstantTimeTextEquals(
        receivedAuth.toLowerCase(),
        _airControlMac(sessionKey, decoded),
      )) {
    throw const FormatException(
      'A File Share control message failed authentication.',
    );
  }
  decoded.remove('auth');
  return decoded;
}

Uint8List _airEncodeDataFrame({
  required int sequence,
  required int plainLength,
  required List<int> mac,
  required List<int> cipherText,
}) {
  if (mac.length != 16) throw ArgumentError('Invalid Poly1305 MAC length.');
  final builder = BytesBuilder(copy: false);
  final header = ByteData(12)
    ..setUint64(0, sequence, Endian.big)
    ..setUint32(8, plainLength, Endian.big);
  builder
    ..add(header.buffer.asUint8List())
    ..add(mac)
    ..add(cipherText);
  return builder.takeBytes();
}

({int sequence, int plainLength, Uint8List mac, Uint8List cipherText})
    _airDecodeDataFrame(_AirShareFrame frame) {
  if (frame.type != _airShareDataFrame || frame.payload.length < 28) {
    throw const FormatException('Invalid encrypted file block.');
  }
  final byteData = ByteData.sublistView(frame.payload);
  final sequence = byteData.getUint64(0, Endian.big);
  final plainLength = byteData.getUint32(8, Endian.big);
  final mac = Uint8List.fromList(frame.payload.sublist(12, 28));
  final cipherText = Uint8List.fromList(frame.payload.sublist(28));
  if (plainLength < 0 ||
      plainLength > _airShareChunkSize ||
      cipherText.length != plainLength) {
    throw const FormatException('Invalid encrypted block length.');
  }
  return (
    sequence: sequence,
    plainLength: plainLength,
    mac: mac,
    cipherText: cipherText,
  );
}

class _AirPublishedFile {
  final String uri;
  final String mimeType;
  final String location;
  final String category;

  const _AirPublishedFile({
    required this.uri,
    required this.mimeType,
    required this.location,
    required this.category,
  });

  factory _AirPublishedFile.fromMap(Map<dynamic, dynamic> map) {
    final uri = map['uri']?.toString() ?? '';
    final mimeType = map['mimeType']?.toString() ?? 'application/octet-stream';
    final location = map['location']?.toString() ?? 'Shared storage';
    final category = map['category']?.toString() ?? 'download';
    if (uri.isEmpty) {
      throw const FormatException('Android did not return a public file URI.');
    }
    return _AirPublishedFile(
      uri: uri,
      mimeType: mimeType,
      location: location,
      category: category,
    );
  }
}

class _AirMediaStore {
  static const MethodChannel _channel =
      MethodChannel('cybersecurity_toolkit/media_store');

  static Future<_AirPublishedFile> publishVerifiedFile({
    required File source,
    required String fileName,
  }) async {
    Future<_AirPublishedFile> invoke() async {
      final result = await _channel.invokeMethod<Map<dynamic, dynamic>>(
        'publishVerifiedFile',
        <String, dynamic>{
          'sourcePath': source.path,
          'fileName': fileName,
        },
      );
      if (result == null) {
        throw PlatformException(
          code: 'MEDIASTORE_EMPTY_RESULT',
          message: 'Android did not return the saved-file information.',
        );
      }
      return _AirPublishedFile.fromMap(result);
    }

    try {
      return await invoke();
    } on PlatformException catch (error) {
      if (error.code != 'STORAGE_PERMISSION_REQUIRED') rethrow;
      final permission = await Permission.storage.request();
      if (!permission.isGranted) {
        throw const FileSystemException(
          'Storage permission is required on Android 9 and older to place received files in Gallery or Downloads.',
        );
      }
      return invoke();
    }
  }

  static Future<void> openPublishedFile({
    required String uri,
    required String mimeType,
  }) async {
    await _channel.invokeMethod<void>(
      'openPublishedFile',
      <String, dynamic>{'uri': uri, 'mimeType': mimeType},
    );
  }

  static Future<File> copyPublishedFileForScan({
    required String uri,
    required String fileName,
  }) async {
    final path = await _channel.invokeMethod<String>(
      'copyPublishedFileForScan',
      <String, dynamic>{'uri': uri, 'fileName': fileName},
    );
    if (path == null || path.isEmpty) {
      throw const FileSystemException(
        'Android could not prepare the received file for scanning.',
      );
    }
    return File(path);
  }
}

Future<Directory> _airReceiveDirectory() async {
  final candidates = <Directory>[];
  try {
    final downloads = await getDownloadsDirectory();
    if (downloads != null) candidates.add(downloads);
  } catch (_) {
    // Some Android versions do not expose a writable public Downloads path.
  }
  try {
    final external = await getExternalStorageDirectory();
    if (external != null) candidates.add(external);
  } catch (_) {
    // Fall back to the application documents directory below.
  }
  candidates.add(await getApplicationDocumentsDirectory());

  Object? lastError;
  for (final base in candidates) {
    final directory = Directory(
      '${base.path}${Platform.pathSeparator}CybersecurityToolkit',
    );
    try {
      if (!await directory.exists()) await directory.create(recursive: true);
      final probe = File(
        '${directory.path}${Platform.pathSeparator}.cybersecurity_toolkit_write_test',
      );
      await probe.writeAsBytes(const <int>[1], flush: true);
      await probe.delete();
      return directory;
    } catch (error) {
      lastError = error;
    }
  }
  throw FileSystemException(
    'Cybersecurity Toolkit could not create a writable receive folder.',
    lastError?.toString(),
  );
}

Future<String> _airUniqueFinalPath(Directory directory, String fileName) async {
  final safeName = _airSafeFileName(fileName);
  final separator = Platform.pathSeparator;
  String candidate = '${directory.path}$separator$safeName';
  if (!await File(candidate).exists()) return candidate;

  final dot = safeName.lastIndexOf('.');
  final hasExtension = dot > 0 && safeName.length - dot <= 20;
  final stem = hasExtension ? safeName.substring(0, dot) : safeName;
  final extension = hasExtension ? safeName.substring(dot) : '';
  for (int counter = 1; counter < 10000; counter++) {
    candidate = '${directory.path}$separator$stem ($counter)$extension';
    if (!await File(candidate).exists()) return candidate;
  }
  return '${directory.path}$separator${DateTime.now().millisecondsSinceEpoch}_$safeName';
}

Future<void> _airSaveTransferHistory({
  required String direction,
  required String fileName,
  required int fileSize,
  required String hash,
  required Duration duration,
  required double averageBytesPerSecond,
  required int resumedBytes,
  bool internetUsed = false,
  String encryptionLabel = 'ChaCha20-Poly1305',
  String? connectionPath,
}) async {
  final now = DateTime.now();
  await HistoryManager.saveHistoryItem(
    HistoryItem(
      id: 'file-share-${now.microsecondsSinceEpoch}-$direction',
      type: 'File Share',
      name: fileName,
      verdict: direction == 'sent' ? 'Sent' : 'Received',
      detectionStats: '${_airFormatBytes(fileSize)} • SHA-256 verified',
      timestamp: now,
      fullData: <String, dynamic>{
        'feature': 'file_share',
        'direction': direction,
        'file_name': fileName,
        'file_size': fileSize,
        'sha256': hash,
        'integrity_verified': true,
        'encrypted': true,
        'internet_used': internetUsed,
        'encryption': encryptionLabel,
        if (connectionPath != null) 'connection_path': connectionPath,
        'duration_ms': duration.inMilliseconds,
        'average_bytes_per_second': averageBytesPerSecond,
        'resumed_bytes': resumedBytes,
      },
    ),
  );
}
