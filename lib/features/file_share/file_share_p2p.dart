part of cybersecurity_toolkit;

const int _p2pShareVersion = 3;
const int _p2pShareChunkSize = 64 * 1024; // 64 KB — optimal for WebRTC SCTP
const int _p2pMaxBufferedBytes = 1024 * 1024; // 1 MB backpressure high-water
const int _p2pLowBufferedBytes = 256 * 1024; // 256 KB low-water resume
const String _p2pQrPrefix = 'cybersecurity-toolkit-share:v3:';
const int _p2pCtrlFrame = 1;
const int _p2pDataFrame = 2;

final X25519 _p2pX25519 = X25519();

/// Cross-network P2P File Share invitation (no IP addresses leaked!).
class _P2pShareInvitation {
  final String sessionId;
  final Uint8List pskBytes;
  final String fileName;
  final int fileSize;
  final String sha256Hash;
  final DateTime expiresAt;

  const _P2pShareInvitation({
    required this.sessionId,
    required this.pskBytes,
    required this.fileName,
    required this.fileSize,
    required this.sha256Hash,
    required this.expiresAt,
  });

  /// Opaque room ID derived via SHA-256 so the signaling relay cannot correlate
  /// room traffic with the invitation's sessionId.
  String get roomId {
    final digest = sha256.convert(
      utf8.encode('CST-P2P-ROOM-v3:$sessionId:${_airBase64UrlEncode(pskBytes)}'),
    );
    return _airBase64UrlEncode(digest.bytes.take(24).toList());
  }

  /// Distinct opaque room ID for the optional zero-storage WSS binary fallback.
  String get streamRoomId {
    final digest = sha256.convert(
      utf8.encode('CST-P2P-STREAM-v3:$roomId'),
    );
    return _airBase64UrlEncode(digest.bytes.take(24).toList());
  }

  /// Separate 256-bit key strictly for blind encryption of signaling envelopes.
  Uint8List get signalKey => _p2pHkdfSha256(
        ikm: pskBytes,
        salt: utf8.encode('CST-P2P-SIGNAL-SALT-v3:$sessionId'),
        info: utf8.encode('CST-P2P-SIGNAL-KEY-v3'),
      );

  /// Pre-X25519 control MAC key authenticating the initial `hello` frame.
  Uint8List get pskControlKey => _p2pHkdfSha256(
        ikm: pskBytes,
        salt: utf8.encode('CST-P2P-HELLO-SALT-v3:$sessionId'),
        info: utf8.encode('CST-P2P-HELLO-KEY-v3'),
      );

  String encode() {
    final payload = <String, dynamic>{
      'v': _p2pShareVersion,
      'i': sessionId,
      'k': _airBase64UrlEncode(pskBytes),
      'n': fileName,
      's': fileSize,
      'd': sha256Hash,
      'e': expiresAt.millisecondsSinceEpoch,
    };
    return '$_p2pQrPrefix${_airBase64UrlEncode(utf8.encode(json.encode(payload)))}';
  }

  static _P2pShareInvitation parse(String raw) {
    final value = raw.trim();
    if (!value.startsWith(_p2pQrPrefix)) {
      throw const FormatException(
        'This is not a Cybersecurity Toolkit P2P invite code (v3).',
      );
    }
    final decoded = utf8.decode(
      _airBase64UrlDecode(value.substring(_p2pQrPrefix.length)),
    );
    final dynamic parsed = json.decode(decoded);
    if (parsed is! Map) {
      throw const FormatException('The invite code is invalid.');
    }
    final map = Map<String, dynamic>.from(parsed);
    final version = map['v'];
    final sessionId = map['i'];
    final key = map['k'];
    final fileName = map['n'];
    final fileSize = map['s'];
    final hash = map['d'];
    final expiry = map['e'];

    if (version != _p2pShareVersion ||
        sessionId is! String ||
        sessionId.length < 10 ||
        key is! String ||
        fileName is! String ||
        fileName.trim().isEmpty ||
        fileSize is! int ||
        fileSize < 0 ||
        hash is! String ||
        !RegExp(r'^[a-fA-F0-9]{64}$').hasMatch(hash) ||
        expiry is! int) {
      throw const FormatException('The invite code is incomplete or invalid.');
    }

    final pskBytes = _airBase64UrlDecode(key);
    if (pskBytes.length != 32) {
      throw const FormatException('The invite encryption key is invalid.');
    }
    final expiresAt = DateTime.fromMillisecondsSinceEpoch(expiry);
    if (DateTime.now().isAfter(expiresAt.add(const Duration(seconds: 20)))) {
      throw const FormatException('This P2P share invite has expired.');
    }

    return _P2pShareInvitation(
      sessionId: sessionId,
      pskBytes: pskBytes,
      fileName: _airSafeFileName(fileName),
      fileSize: fileSize,
      sha256Hash: hash.toLowerCase(),
      expiresAt: expiresAt,
    );
  }
}

/// RFC 5869 HKDF-SHA256 (32-byte output) using `package:crypto`.
Uint8List _p2pHkdfSha256({
  required List<int> ikm,
  required List<int> salt,
  required List<int> info,
}) {
  final prk = Hmac(sha256, salt).convert(ikm).bytes;
  final okm = Hmac(sha256, prk).convert(<int>[...info, 1]).bytes;
  return Uint8List.fromList(okm);
}

class _P2pDerivedSessionKeys {
  final Uint8List dataKey;
  final Uint8List controlKey;
  final String approvalCode;

  const _P2pDerivedSessionKeys({
    required this.dataKey,
    required this.controlKey,
    required this.approvalCode,
  });

  static Future<_P2pDerivedSessionKeys> derive({
    required _P2pShareInvitation invitation,
    required SimpleKeyPair localEph,
    required List<int> remoteEphPubBytes,
    required List<int> senderEphPubBytes,
    required List<int> receiverEphPubBytes,
    required List<int> receiverNonce,
  }) async {
    final shared = await _p2pX25519.sharedSecretKey(
      keyPair: localEph,
      remotePublicKey: SimplePublicKey(
        remoteEphPubBytes,
        type: KeyPairType.x25519,
      ),
    );
    final sharedBytes = await shared.extractBytes();

    final transcript = sha256.convert(<int>[
      ...utf8.encode('CST-P2P-TRANSCRIPT-v3|'),
      ...utf8.encode(invitation.sessionId),
      ...utf8.encode('|'),
      ...utf8.encode(invitation.sha256Hash),
      ...utf8.encode('|'),
      ...senderEphPubBytes,
      ...utf8.encode('|'),
      ...receiverEphPubBytes,
      ...utf8.encode('|'),
      ...receiverNonce,
      ...utf8.encode('|'),
      ...invitation.pskBytes,
    ]).bytes;

    final ikm = <int>[...sharedBytes, ...invitation.pskBytes];
    final dataKey = _p2pHkdfSha256(
      ikm: ikm,
      salt: transcript,
      info: utf8.encode('CST-P2P-DATA-CHACHA20POLY1305-v3'),
    );
    final controlKey = _p2pHkdfSha256(
      ikm: ikm,
      salt: transcript,
      info: utf8.encode('CST-P2P-CTRL-HMACSHA256-v3'),
    );

    final sasDigest = sha256.convert(<int>[
      ...utf8.encode('CST-P2P-SAS-v3|'),
      ...transcript,
    ]);
    final firstFour = Uint8List.fromList(sasDigest.bytes.take(4).toList());
    final number = ByteData.sublistView(firstFour).getUint32(0, Endian.big);
    final code = (number % 1000000).toString().padLeft(6, '0');

    return _P2pDerivedSessionKeys(
      dataKey: dataKey,
      controlKey: controlKey,
      approvalCode: code,
    );
  }
}

/// Blind WebSocket signaling channel: encrypts every SDP/ICE packet with
/// ChaCha20-Poly1305 before it ever touches the Render signaling relay.
class _P2pBlindSignalingClient {
  final _P2pShareInvitation invitation;
  final String role; // 'sender' or 'receiver'
  final void Function(Map<String, dynamic> msg) onDecryptedSignal;
  final VoidCallback onPeerReady;
  final VoidCallback onPeerLeft;
  final void Function(String err)? onError;

  WebSocket? _ws;
  StreamSubscription<dynamic>? _sub;
  bool _closed = false;
  int _sendSeq = 0;
  late final SecretKey _secretKey;

  _P2pBlindSignalingClient({
    required this.invitation,
    required this.role,
    required this.onDecryptedSignal,
    required this.onPeerReady,
    required this.onPeerLeft,
    this.onError,
  }) {
    _secretKey = SecretKey(invitation.signalKey);
  }

  Future<void> connect() async {
    final baseHttp = await BackendSettings.getBaseUrl();
    final httpUri = Uri.parse(baseHttp);
    final wsScheme = httpUri.scheme == 'http' ? 'ws' : 'wss';
    final wsUri = httpUri.replace(
      scheme: wsScheme,
      path: '${httpUri.path.replaceAll(RegExp(r'/$'), '')}/ws/share/${invitation.roomId}',
      queryParameters: {'role': role},
    );

    final ws = await WebSocket.connect(wsUri.toString())
        .timeout(const Duration(seconds: 25));
    if (_closed) {
      await ws.close();
      return;
    }
    _ws = ws;
    ws.pingInterval = const Duration(seconds: 20);

    _sub = ws.listen(
      (raw) {
        if (raw is String) {
          unawaited(_handleIncoming(raw));
        }
      },
      onError: (e) {
        if (!_closed) onError?.call('Signaling connection failed: $e');
      },
      onDone: () {
        if (!_closed && ws.closeCode != null && ws.closeCode != 1000) {
          onError?.call('Signaling closed (code ${ws.closeCode}).');
        }
      },
    );
  }

  Future<void> _handleIncoming(String raw) async {
    if (_closed) return;
    try {
      final decoded = json.decode(raw);
      if (decoded is! Map) return;
      final event = decoded['event'];
      if (event == 'peer_ready') {
        onPeerReady();
        return;
      }
      if (event == 'peer_left') {
        onPeerLeft();
        return;
      }
      final nB64 = decoded['n'];
      final ctB64 = decoded['ct'];
      final mB64 = decoded['m'];
      final seq = decoded['s'];
      if (nB64 is! String ||
          ctB64 is! String ||
          mB64 is! String ||
          seq is! int) {
        return;
      }
      final box = SecretBox(
        _airBase64UrlDecode(ctB64),
        nonce: _airBase64UrlDecode(nB64),
        mac: Mac(_airBase64UrlDecode(mB64)),
      );
      final plain = await _airShareCipher.decrypt(
        box,
        secretKey: _secretKey,
        aad: utf8.encode('sig:${invitation.roomId}:$seq'),
      );
      final payload = json.decode(utf8.decode(plain));
      if (payload is Map) {
        onDecryptedSignal(Map<String, dynamic>.from(payload));
      }
    } catch (_) {
      // Drop unauthenticated or malformed envelopes silently.
    }
  }

  Future<void> sendEncrypted(Map<String, dynamic> payload) async {
    final ws = _ws;
    if (_closed || ws == null) return;
    final seq = ++_sendSeq;
    final nonce = _airRandomBytes(12);
    final clear = utf8.encode(json.encode(payload));
    final box = await _airShareCipher.encrypt(
      clear,
      secretKey: _secretKey,
      nonce: nonce,
      aad: utf8.encode('sig:${invitation.roomId}:$seq'),
    );
    ws.add(json.encode(<String, dynamic>{
      's': seq,
      'n': _airBase64UrlEncode(nonce),
      'm': _airBase64UrlEncode(box.mac.bytes),
      'ct': _airBase64UrlEncode(box.cipherText),
    }));
  }

  Future<void> close() async {
    _closed = true;
    await _sub?.cancel();
    _sub = null;
    try {
      await _ws?.close();
    } catch (_) {}
    _ws = null;
  }
}

/// Fetches STUN/TURN config from backend (falls back cleanly to public STUN).
Future<Map<String, dynamic>> _p2pFetchIceConfig() async {
  try {
    final base = await BackendSettings.getBaseUrl();
    final resp = await http
        .get(Uri.parse('$base/share/ice-config'))
        .timeout(const Duration(seconds: 10));
    if (resp.statusCode == 200) {
      final decoded = json.decode(resp.body);
      if (decoded is Map && decoded['iceServers'] is List) {
        return {
          'iceServers': decoded['iceServers'],
          'sdpSemantics': 'unified-plan',
        };
      }
    }
  } catch (_) {}
  return {
    'iceServers': [
      {'urls': 'stun:stun.l.google.com:19302'},
      {'urls': 'stun:stun1.l.google.com:19302'},
      {'urls': 'stun:stun.cloudflare.com:3478'},
    ],
    'sdpSemantics': 'unified-plan',
  };
}

/// Reads the winning WebRTC ICE candidate type for a user-facing path label.
Future<String> _p2pDescribeConnectionPath(rtc.RTCPeerConnection pc) async {
  try {
    final stats = await pc.getStats();
    final candidates = <String, Map<dynamic, dynamic>>{};
    for (final report in stats) {
      if (report.type == 'local-candidate' ||
          report.type == 'remote-candidate') {
        candidates[report.id] = report.values;
      }
    }
    for (final report in stats) {
      if (report.type == 'candidate-pair') {
        final v = report.values;
        final succeeded =
            v['nominated'] == true || v['state'] == 'succeeded';
        if (!succeeded) continue;
        final local = candidates[v['localCandidateId']?.toString() ?? ''];
        final remote = candidates[v['remoteCandidateId']?.toString() ?? ''];
        final lt = local?['candidateType']?.toString() ?? '';
        final rt = remote?['candidateType']?.toString() ?? '';
        if (lt == 'relay' || rt == 'relay') {
          return 'Encrypted Relay (TURN)';
        }
        if (lt == 'host' && rt == 'host') {
          return 'Direct P2P (Same Wi-Fi)';
        }
        if (lt.isNotEmpty || rt.isNotEmpty) {
          return 'Direct P2P (Internet)';
        }
      }
    }
  } catch (_) {}
  return 'Direct P2P (Encrypted)';
}

/// Binary framing helpers for WebRTC DataChannel (ordered reliable SCTP).
Uint8List _p2pPackControl(Map<String, dynamic> data, Uint8List macKey) {
  final unsigned = Map<String, dynamic>.from(data)..remove('auth');
  final canonical = json.encode(_airCanonicalJsonValue(unsigned));
  final mac = Hmac(sha256, macKey).convert(utf8.encode(canonical)).toString();
  final signed = Map<String, dynamic>.from(unsigned)..['auth'] = mac;
  final body = utf8.encode(json.encode(signed));
  final out = Uint8List(body.length + 1);
  out[0] = _p2pCtrlFrame;
  out.setRange(1, out.length, body);
  return out;
}

Map<String, dynamic> _p2pUnpackControl(Uint8List frame, Uint8List macKey) {
  if (frame.isEmpty || frame[0] != _p2pCtrlFrame) {
    throw const FormatException('Expected an encrypted control frame.');
  }
  final decoded = json.decode(utf8.decode(Uint8List.sublistView(frame, 1)));
  if (decoded is! Map) {
    throw const FormatException('Invalid control payload.');
  }
  final map = Map<String, dynamic>.from(decoded);
  final receivedAuth = map['auth'];
  final unsigned = Map<String, dynamic>.from(map)..remove('auth');
  final canonical = json.encode(_airCanonicalJsonValue(unsigned));
  final expectedAuth =
      Hmac(sha256, macKey).convert(utf8.encode(canonical)).toString();
  if (receivedAuth is! String ||
      receivedAuth.length != 64 ||
      !_airConstantTimeTextEquals(receivedAuth.toLowerCase(), expectedAuth)) {
    throw const FormatException('A P2P control message failed authentication.');
  }
  return unsigned;
}

Uint8List _p2pPackData({
  required int sequence,
  required int plainLength,
  required List<int> mac,
  required List<int> cipherText,
}) {
  final out = Uint8List(1 + 12 + 16 + cipherText.length);
  out[0] = _p2pDataFrame;
  final header = ByteData.sublistView(out, 1, 13);
  header.setUint64(0, sequence, Endian.big);
  header.setUint32(8, plainLength, Endian.big);
  out.setRange(13, 29, mac);
  out.setRange(29, out.length, cipherText);
  return out;
}

({int sequence, int plainLength, Uint8List mac, Uint8List cipherText})
    _p2pUnpackData(Uint8List frame) {
  if (frame.length < 29 || frame[0] != _p2pDataFrame) {
    throw const FormatException('Invalid encrypted data frame.');
  }
  final header = ByteData.sublistView(frame, 1, 13);
  final sequence = header.getUint64(0, Endian.big);
  final plainLength = header.getUint32(8, Endian.big);
  if (plainLength < 0 ||
      plainLength > _p2pShareChunkSize ||
      frame.length - 29 != plainLength) {
    throw const FormatException('Invalid encrypted chunk length.');
  }
  return (
    sequence: sequence,
    plainLength: plainLength,
    mac: Uint8List.sublistView(frame, 13, 29),
    cipherText: Uint8List.sublistView(frame, 29),
  );
}

Future<void> _p2pWaitForChannelDrain(rtc.RTCDataChannel dc) async {
  int waits = 0;
  while ((dc.bufferedAmount ?? 0) > _p2pMaxBufferedBytes) {
    await Future<void>.delayed(const Duration(milliseconds: 12));
    waits++;
    if (waits > 2500) {
      throw const SocketException('The P2P transfer stalled.');
    }
  }
}

class _P2pFrameQueue {
  final Queue<Uint8List> _items = ListQueue<Uint8List>();
  Completer<void>? _waiter;
  bool _closed = false;
  String? _error;

  void push(Uint8List frame) {
    if (_closed) return;
    _items.add(frame);
    _wake();
  }

  void close([String? error]) {
    _closed = true;
    _error = error;
    _wake();
  }

  void _wake() {
    final w = _waiter;
    _waiter = null;
    if (w != null && !w.isCompleted) w.complete();
  }

  Future<Uint8List> next({Duration timeout = const Duration(seconds: 60)}) async {
    while (_items.isEmpty) {
      if (_error != null) {
        throw SocketException(_error!);
      }
      if (_closed) {
        throw const SocketException('The peer closed the P2P connection.');
      }
      _waiter ??= Completer<void>();
      await _waiter!.future.timeout(timeout);
    }
    return _items.removeFirst();
  }
}

/// Thin abstraction over either WebRTC DataChannel (direct P2P) or the
/// zero-storage encrypted WSS binary relay (fallback for strict symmetric NAT).
class _P2pBinaryChannel {
  final Future<void> Function(Uint8List frame) _send;
  final Future<void> Function() _close;
  final bool isRelay;

  const _P2pBinaryChannel({
    required Future<void> Function(Uint8List frame) onSend,
    required Future<void> Function() onClose,
    required this.isRelay,
  })  : _send = onSend,
        _close = onClose;

  factory _P2pBinaryChannel.fromDataChannel(rtc.RTCDataChannel dc) {
    return _P2pBinaryChannel(
      isRelay: false,
      onSend: (frame) async {
        await _p2pWaitForChannelDrain(dc);
        await dc.send(rtc.RTCDataChannelMessage.fromBinary(frame));
      },
      onClose: () async {
        try {
          await dc.close();
        } catch (_) {}
      },
    );
  }

  Future<void> send(Uint8List frame) => _send(frame);
  Future<void> close() => _close();
}

Future<_P2pBinaryChannel> _p2pConnectStreamRelay({
  required _P2pShareInvitation invitation,
  required String role,
  required _P2pFrameQueue frames,
}) async {
  final baseHttp = await BackendSettings.getBaseUrl();
  final httpUri = Uri.parse(baseHttp);
  final wsScheme = httpUri.scheme == 'http' ? 'ws' : 'wss';
  final wsUri = httpUri.replace(
    scheme: wsScheme,
    path:
        '${httpUri.path.replaceAll(RegExp(r'/$'), '')}/ws/share/${invitation.streamRoomId}/stream',
    queryParameters: {'role': role},
  );

  final ws = await WebSocket.connect(wsUri.toString())
      .timeout(const Duration(seconds: 25));
  ws.pingInterval = const Duration(seconds: 20);

  final paired = Completer<void>();
  bool closed = false;

  final sub = ws.listen(
    (raw) {
      if (raw is List<int>) {
        final bytes = raw is Uint8List ? raw : Uint8List.fromList(raw);
        if (!paired.isCompleted) {
          if (bytes.length == 1 && bytes[0] == 0) {
            paired.complete();
            return;
          }
          paired.complete();
        }
        if (bytes.isNotEmpty) {
          frames.push(bytes);
        }
      }
    },
    onError: (e) {
      if (!paired.isCompleted) {
        paired.completeError(SocketException('Encrypted relay failed: $e'));
      }
      if (!closed) frames.close('Encrypted relay connection failed.');
    },
    onDone: () {
      if (!paired.isCompleted) {
        paired.completeError(
          const SocketException('Peer did not join the encrypted relay.'),
        );
      }
      if (!closed) frames.close('The peer closed the encrypted relay.');
    },
  );

  try {
    await paired.future.timeout(const Duration(seconds: 65));
  } catch (e) {
    closed = true;
    await sub.cancel();
    try {
      await ws.close();
    } catch (_) {}
    rethrow;
  }

  return _P2pBinaryChannel(
    isRelay: true,
    onSend: (frame) async {
      if (closed) throw const SocketException('Encrypted relay closed.');
      ws.add(frame);
    },
    onClose: () async {
      closed = true;
      await sub.cancel();
      try {
        await ws.close();
      } catch (_) {}
    },
  );
}
