part of cybersecurity_toolkit;

/// Live cross-network WebRTC + X25519 + HKDF-SHA256 + ChaCha20-Poly1305 sender.
/// Streams 64 KB authenticated blocks directly to the receiver with zero cloud
/// storage and closes the blind signaling WebSocket once P2P connects.
class _P2pSenderSession {
  final _P2pShareInvitation invitation;
  final File file;
  final void Function(String status) onStatus;
  final void Function(String path) onPath;
  final void Function(String approvalCode) onApprovalRequired;
  final void Function(int sentBytes, double progress, double speed) onProgress;
  final void Function() onComplete;
  final void Function(String message) onFailed;

  _P2pBlindSignalingClient? _sig;
  rtc.RTCPeerConnection? _pc;
  rtc.RTCDataChannel? _dc;
  _P2pBinaryChannel? _channel;
  Timer? _fallbackTimer;
  final _P2pFrameQueue _frames = _P2pFrameQueue();
  final List<rtc.RTCIceCandidate> _pendingRemoteIce = [];
  Completer<bool>? _approvalCompleter;
  bool _remoteDescSet = false;
  bool _offerSent = false;
  bool _fallingBack = false;
  bool _transferStarted = false;
  bool _cancelled = false;
  bool _disposed = false;
  String _pathLabel = 'Connecting…';

  _P2pSenderSession({
    required this.invitation,
    required this.file,
    required this.onStatus,
    required this.onPath,
    required this.onApprovalRequired,
    required this.onProgress,
    required this.onComplete,
    required this.onFailed,
  });

  Future<void> start() async {
    onStatus('Opening encrypted signaling channel…');
    final iceConfig = await _p2pFetchIceConfig();
    if (_cancelled) return;

    final pc = await rtc.createPeerConnection(iceConfig);
    _pc = pc;

    final dcInit = rtc.RTCDataChannelInit()..ordered = true;
    final dc = await pc.createDataChannel('cst-e2ee-v3', dcInit);
    _dc = dc;
    _wireDataChannel(dc);

    final sig = _P2pBlindSignalingClient(
      invitation: invitation,
      role: 'sender',
      onPeerReady: () => unawaited(_sendOfferIfNeeded()),
      onPeerLeft: () {
        if (!_transferStarted && !_disposed) {
          onStatus('Waiting for receiver to connect…');
        }
      },
      onDecryptedSignal: (msg) => unawaited(_handleSignal(msg)),
      onError: (err) {
        if (!_transferStarted && !_disposed) {
          onFailed(err);
        }
      },
    );
    _sig = sig;

    pc.onIceCandidate = (candidate) {
      if (_disposed || candidate.candidate == null) return;
      unawaited(sig.sendEncrypted({
        'type': 'ice',
        'candidate': candidate.toMap(),
      }));
    };

    pc.onConnectionState = (state) {
      if (_disposed || _transferStarted) return;
      if (state == rtc.RTCPeerConnectionState.RTCPeerConnectionStateFailed) {
        unawaited(_fallbackToWssRelay());
      }
    };

    await sig.connect();
    if (!_cancelled && !_disposed) {
      onStatus(
        'Ready. Have the receiver scan this QR or paste the invite code (any Wi-Fi or mobile data).',
      );
    }
  }

  void _wireDataChannel(rtc.RTCDataChannel dc) {
    dc.onDataChannelState = (state) {
      if (_disposed || _fallingBack) return;
      if (state == rtc.RTCDataChannelState.RTCDataChannelOpen) {
        _fallbackTimer?.cancel();
        _fallbackTimer = null;
        final ch = _P2pBinaryChannel.fromDataChannel(dc);
        _channel = ch;
        unawaited(_onChannelOpen(ch));
      } else if (state == rtc.RTCDataChannelState.RTCDataChannelClosed &&
          _transferStarted) {
        _frames.close('The receiver closed the P2P channel.');
      }
    };
    dc.onMessage = (msg) {
      if (msg.isBinary && msg.binary.isNotEmpty) {
        _frames.push(msg.binary);
      }
    };
  }

  Future<void> _sendOfferIfNeeded() async {
    if (_offerSent || _disposed || _pc == null || _sig == null) return;
    _offerSent = true;
    onStatus('Receiver found! Establishing encrypted P2P link…');
    final offer = await _pc!.createOffer();
    await _pc!.setLocalDescription(offer);
    await _sig!.sendEncrypted({
      'type': 'offer',
      'sdp': offer.sdp,
      'sdpType': offer.type,
    });
    _fallbackTimer?.cancel();
    _fallbackTimer = Timer(const Duration(seconds: 12), () {
      if (!_transferStarted && !_disposed && !_fallingBack) {
        unawaited(_fallbackToWssRelay());
      }
    });
  }

  Future<void> _fallbackToWssRelay() async {
    if (_fallingBack || _transferStarted || _disposed || _cancelled) return;
    _fallingBack = true;
    _fallbackTimer?.cancel();
    _fallbackTimer = null;
    onStatus(
      'Direct P2P blocked by NAT — switching to zero-storage encrypted relay…',
    );
    await _sig?.close();
    _sig = null;
    try {
      await _dc?.close();
    } catch (_) {}
    _dc = null;
    try {
      await _pc?.close();
    } catch (_) {}
    _pc = null;

    try {
      final relay = await _p2pConnectStreamRelay(
        invitation: invitation,
        role: 'sender',
        frames: _frames,
      );
      if (_disposed || _cancelled) {
        await relay.close();
        return;
      }
      _channel = relay;
      await _onChannelOpen(relay);
    } catch (e) {
      if (!_disposed && !_cancelled) {
        onFailed(
          'Could not connect directly or via encrypted relay. ${e.toString().replaceFirst('SocketException: ', '')}',
        );
      }
    }
  }

  Future<void> _handleSignal(Map<String, dynamic> msg) async {
    if (_disposed || _pc == null) return;
    final type = msg['type']?.toString();
    if (type == 'answer') {
      final sdp = msg['sdp']?.toString();
      final sdpType = msg['sdpType']?.toString() ?? 'answer';
      if (sdp == null) return;
      await _pc!.setRemoteDescription(rtc.RTCSessionDescription(sdp, sdpType));
      _remoteDescSet = true;
      for (final c in _pendingRemoteIce) {
        await _pc!.addCandidate(c);
      }
      _pendingRemoteIce.clear();
    } else if (type == 'ice') {
      final cmap = msg['candidate'];
      if (cmap is! Map) return;
      final candidate = rtc.RTCIceCandidate(
        cmap['candidate']?.toString(),
        cmap['sdpMid']?.toString(),
        cmap['sdpMLineIndex'] is int ? cmap['sdpMLineIndex'] as int : null,
      );
      if (_remoteDescSet) {
        await _pc!.addCandidate(candidate);
      } else {
        _pendingRemoteIce.add(candidate);
      }
    }
  }

  void answerApproval(bool approved) {
    final c = _approvalCompleter;
    if (c != null && !c.isCompleted) {
      c.complete(approved);
    }
  }

  Future<void> _onChannelOpen(_P2pBinaryChannel channel) async {
    if (_transferStarted || _disposed) return;
    _transferStarted = true;
    final pc = _pc;
    final startedAt = DateTime.now();
    RandomAccessFile? input;

    // Close the blind signaling WebSocket immediately — zero further signaling contact!
    unawaited(_sig?.close());
    _sig = null;

    try {
      _pathLabel = channel.isRelay
          ? 'Encrypted Relay (WSS TLS 1.3)'
          : (pc != null
              ? await _p2pDescribeConnectionPath(pc)
              : 'Direct P2P (Encrypted)');
      if (!_disposed) onPath(_pathLabel);
      onStatus('Link open ($_pathLabel). Running X25519 key exchange…');

      // 1. Receive authenticated `hello` with receiver's fresh X25519 ephemeral pubkey
      final hello = _p2pUnpackControl(
        await _frames.next(timeout: const Duration(seconds: 25)),
        invitation.pskControlKey,
      );
      if (hello['type'] != 'hello' || hello['session'] != invitation.sessionId) {
        throw const FormatException('Invalid P2P handshake message.');
      }
      if (DateTime.now().isAfter(invitation.expiresAt)) {
        throw const FormatException('This P2P share session has expired.');
      }
      final rxPubB64 = hello['rx_eph_pub'];
      final rxNonceB64 = hello['rx_nonce'];
      final offset = hello['offset'];
      if (rxPubB64 is! String || rxNonceB64 is! String || offset is! int) {
        throw const FormatException('Incomplete P2P handshake.');
      }
      final rxPubBytes = _airBase64UrlDecode(rxPubB64);
      final rxNonce = _airBase64UrlDecode(rxNonceB64);
      if (rxPubBytes.length != 32 ||
          rxNonce.length != 16 ||
          offset < 0 ||
          offset > invitation.fileSize ||
          offset % _p2pShareChunkSize != 0) {
        throw const FormatException('Invalid receiver handshake parameters.');
      }

      // 2. Generate sender's fresh X25519 ephemeral keypair & derive forward-secret keys
      final txEph = await _p2pX25519.newKeyPair();
      final txPubBytes = (await txEph.extractPublicKey()).bytes;
      final keys = await _P2pDerivedSessionKeys.derive(
        invitation: invitation,
        localEph: txEph,
        remoteEphPubBytes: rxPubBytes,
        senderEphPubBytes: txPubBytes,
        receiverEphPubBytes: rxPubBytes,
        receiverNonce: rxNonce,
      );
      final noncePrefix = _airRandomBytes(4);

      await channel.send(
        _p2pPackControl(
          <String, dynamic>{
            'type': 'key_offer',
            'session': invitation.sessionId,
            'tx_eph_pub': _airBase64UrlEncode(txPubBytes),
            'nonce_prefix': _airBase64UrlEncode(noncePrefix),
          },
          invitation.pskControlKey,
        ),
      );

      // 3. Require explicit sender approval on matching 6-digit SAS code
      final approval = Completer<bool>();
      _approvalCompleter = approval;
      if (!_disposed) {
        onApprovalRequired(keys.approvalCode);
        onStatus(
          'Compare this 6-digit code with the receiver. Tap Approve only if both phones match.',
        );
      }

      final approved = await approval.future.timeout(
        const Duration(seconds: 75),
        onTimeout: () => false,
      );
      _approvalCompleter = null;
      if (!approved || _cancelled || _disposed) {
        final msg = _cancelled
            ? 'The sender cancelled the transfer.'
            : 'Approval rejected or timed out.';
        try {
          await channel.send(
            _p2pPackControl({'type': 'error', 'message': msg}, keys.controlKey),
          );
        } catch (_) {}
        onFailed(msg);
        return;
      }

      // 4. Send authenticated `start` frame
      await channel.send(
        _p2pPackControl(
          <String, dynamic>{
            'type': 'start',
            'session': invitation.sessionId,
            'file_size': invitation.fileSize,
            'sha256': invitation.sha256Hash,
            'chunk_size': _p2pShareChunkSize,
            'offset': offset,
            'cipher': channel.isRelay
                ? 'TLS1.3+X25519+ChaCha20-Poly1305'
                : 'DTLS1.3+X25519+ChaCha20-Poly1305',
          },
          keys.controlKey,
        ),
      );

      onStatus(
        offset > 0
            ? 'Resuming encrypted live stream ($_pathLabel)…'
            : 'Streaming encrypted 64 KB blocks live ($_pathLabel)…',
      );

      // 5. Stream & encrypt 64 KB blocks in real time with backpressure control
      input = await file.open(mode: FileMode.read);
      await input.setPosition(offset);
      final secretKey = SecretKey(keys.dataKey);
      int seq = offset ~/ _p2pShareChunkSize;
      int sent = offset;
      int bytesSinceUpdate = 0;
      DateTime speedAt = DateTime.now();

      while (sent < invitation.fileSize) {
        if (_cancelled || _disposed) {
          throw const FileSystemException('Transfer cancelled.');
        }
        final remaining = invitation.fileSize - sent;
        final clear = await input.read(math.min(_p2pShareChunkSize, remaining));
        if (clear.isEmpty) {
          throw const FileSystemException('The selected file changed during transfer.');
        }
        final nonce = _airNonce(noncePrefix, seq);
        final box = await _airShareCipher.encrypt(
          clear,
          secretKey: secretKey,
          nonce: nonce,
          aad: utf8.encode('v3:${invitation.sessionId}:$seq:${clear.length}'),
        );
        await channel.send(
          _p2pPackData(
            sequence: seq,
            plainLength: clear.length,
            mac: box.mac.bytes,
            cipherText: box.cipherText,
          ),
        );
        if (channel.isRelay && seq % 4 == 0) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        sent += clear.length;
        bytesSinceUpdate += clear.length;
        seq++;
        final now = DateTime.now();
        final elapsed = now.difference(speedAt).inMilliseconds;
        if (elapsed >= 220 || sent == invitation.fileSize) {
          final speed = elapsed > 0 ? bytesSinceUpdate * 1000 / elapsed : 0.0;
          bytesSinceUpdate = 0;
          speedAt = now;
          if (!_disposed) {
            onProgress(
              sent,
              invitation.fileSize == 0 ? 1 : sent / invitation.fileSize,
              speed,
            );
          }
        }
      }

      // 6. Send authenticated `complete` and wait for receiver SHA-256 ACK
      await channel.send(
        _p2pPackControl(
          <String, dynamic>{
            'type': 'complete',
            'sha256': invitation.sha256Hash,
            'bytes': invitation.fileSize,
          },
          keys.controlKey,
        ),
      );
      onStatus('All blocks sent. Waiting for receiver SHA-256 confirmation…');

      final ack = _p2pUnpackControl(
        await _frames.next(timeout: const Duration(seconds: 60)),
        keys.controlKey,
      );
      if (ack['type'] != 'verified' || ack['sha256'] != invitation.sha256Hash) {
        throw const FormatException('Receiver could not verify file integrity.');
      }

      final duration = DateTime.now().difference(startedAt);
      final transferred = invitation.fileSize - offset;
      final avgSpeed = duration.inMilliseconds > 0
          ? transferred * 1000 / duration.inMilliseconds
          : 0.0;
      await _airSaveTransferHistory(
        direction: 'sent',
        fileName: invitation.fileName,
        fileSize: invitation.fileSize,
        hash: invitation.sha256Hash,
        duration: duration,
        averageBytesPerSecond: avgSpeed,
        resumedBytes: offset,
        internetUsed: true,
        encryptionLabel: channel.isRelay
            ? 'TLS 1.3 + X25519 + ChaCha20-Poly1305'
            : 'DTLS 1.3 + X25519 + ChaCha20-Poly1305',
        connectionPath: _pathLabel,
      );
      if (!_disposed) onComplete();
    } catch (e) {
      if (!_disposed && !_cancelled) {
        onFailed(e.toString().replaceFirst('Exception: ', '').replaceFirst('FormatException: ', ''));
      }
    } finally {
      await input?.close();
      await dispose();
    }
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _cancelled = true;
    _fallbackTimer?.cancel();
    _fallbackTimer = null;
    final c = _approvalCompleter;
    if (c != null && !c.isCompleted) c.complete(false);
    _approvalCompleter = null;
    _frames.close();
    await _sig?.close();
    _sig = null;
    await _channel?.close();
    _channel = null;
    try {
      await _dc?.close();
    } catch (_) {}
    _dc = null;
    try {
      await _pc?.close();
    } catch (_) {}
    _pc = null;
  }
}

/// Live cross-network WebRTC + X25519 + HKDF-SHA256 + ChaCha20-Poly1305 receiver.
/// Decrypts and authenticates EVERY 64 KB chunk in real time straight to disk.
class _P2pReceiverSession {
  final _P2pShareInvitation invitation;
  final void Function(String status) onStatus;
  final void Function(String path) onPath;
  final void Function(String approvalCode) onApprovalCode;
  final void Function(int receivedBytes, double progress, double speed) onProgress;
  final void Function({
    required File? privateFile,
    required _AirPublishedFile? published,
    required String savedPath,
    required int resumedBytes,
    Object? publishError,
  }) onComplete;
  final void Function(String message) onFailed;

  _P2pBlindSignalingClient? _sig;
  rtc.RTCPeerConnection? _pc;
  rtc.RTCDataChannel? _dc;
  _P2pBinaryChannel? _channel;
  Timer? _fallbackTimer;
  final _P2pFrameQueue _frames = _P2pFrameQueue();
  final List<rtc.RTCIceCandidate> _pendingRemoteIce = [];
  bool _remoteDescSet = false;
  bool _fallingBack = false;
  bool _receiveStarted = false;
  bool _cancelled = false;
  bool _disposed = false;
  String? _partialPath;
  String _pathLabel = 'Connecting…';

  _P2pReceiverSession({
    required this.invitation,
    required this.onStatus,
    required this.onPath,
    required this.onApprovalCode,
    required this.onProgress,
    required this.onComplete,
    required this.onFailed,
  });

  Future<void> start() async {
    onStatus('Connecting securely to sender across network…');
    final iceConfig = await _p2pFetchIceConfig();
    if (_cancelled) return;

    final pc = await rtc.createPeerConnection(iceConfig);
    _pc = pc;

    pc.onDataChannel = (dc) {
      if (_disposed || _fallingBack) return;
      _dc = dc;
      _wireDataChannel(dc);
      if (dc.state == rtc.RTCDataChannelState.RTCDataChannelOpen) {
        _fallbackTimer?.cancel();
        _fallbackTimer = null;
        final ch = _P2pBinaryChannel.fromDataChannel(dc);
        _channel = ch;
        unawaited(_onChannelOpen(ch));
      }
    };

    final sig = _P2pBlindSignalingClient(
      invitation: invitation,
      role: 'receiver',
      onPeerReady: () {
        if (!_receiveStarted && !_disposed) {
          onStatus('Sender found! Negotiating encrypted P2P connection…');
        }
      },
      onPeerLeft: () {
        if (!_receiveStarted && !_disposed) {
          onStatus('Waiting for sender to come online…');
        }
      },
      onDecryptedSignal: (msg) => unawaited(_handleSignal(msg)),
      onError: (err) {
        if (!_receiveStarted && !_disposed) {
          onFailed(err);
        }
      },
    );
    _sig = sig;

    pc.onIceCandidate = (candidate) {
      if (_disposed || candidate.candidate == null) return;
      unawaited(sig.sendEncrypted({
        'type': 'ice',
        'candidate': candidate.toMap(),
      }));
    };

    pc.onConnectionState = (state) {
      if (_disposed || _receiveStarted) return;
      if (state == rtc.RTCPeerConnectionState.RTCPeerConnectionStateFailed) {
        unawaited(_fallbackToWssRelay());
      }
    };

    await sig.connect();
  }

  void _wireDataChannel(rtc.RTCDataChannel dc) {
    dc.onDataChannelState = (state) {
      if (_disposed || _fallingBack) return;
      if (state == rtc.RTCDataChannelState.RTCDataChannelOpen) {
        _fallbackTimer?.cancel();
        _fallbackTimer = null;
        final ch = _P2pBinaryChannel.fromDataChannel(dc);
        _channel = ch;
        unawaited(_onChannelOpen(ch));
      } else if (state == rtc.RTCDataChannelState.RTCDataChannelClosed &&
          _receiveStarted) {
        _frames.close('The sender closed the P2P channel.');
      }
    };
    dc.onMessage = (msg) {
      if (msg.isBinary && msg.binary.isNotEmpty) {
        _frames.push(msg.binary);
      }
    };
  }

  Future<void> _handleSignal(Map<String, dynamic> msg) async {
    if (_disposed || _pc == null || _sig == null) return;
    final type = msg['type']?.toString();
    if (type == 'offer') {
      final sdp = msg['sdp']?.toString();
      final sdpType = msg['sdpType']?.toString() ?? 'offer';
      if (sdp == null) return;
      await _pc!.setRemoteDescription(rtc.RTCSessionDescription(sdp, sdpType));
      _remoteDescSet = true;
      for (final c in _pendingRemoteIce) {
        await _pc!.addCandidate(c);
      }
      _pendingRemoteIce.clear();
      final answer = await _pc!.createAnswer();
      await _pc!.setLocalDescription(answer);
      await _sig!.sendEncrypted({
        'type': 'answer',
        'sdp': answer.sdp,
        'sdpType': answer.type,
      });
      _fallbackTimer?.cancel();
      _fallbackTimer = Timer(const Duration(seconds: 12), () {
        if (!_receiveStarted && !_disposed && !_fallingBack) {
          unawaited(_fallbackToWssRelay());
        }
      });
    } else if (type == 'ice') {
      final cmap = msg['candidate'];
      if (cmap is! Map) return;
      final candidate = rtc.RTCIceCandidate(
        cmap['candidate']?.toString(),
        cmap['sdpMid']?.toString(),
        cmap['sdpMLineIndex'] is int ? cmap['sdpMLineIndex'] as int : null,
      );
      if (_remoteDescSet) {
        await _pc!.addCandidate(candidate);
      } else {
        _pendingRemoteIce.add(candidate);
      }
    }
  }

  Future<void> _fallbackToWssRelay() async {
    if (_fallingBack || _receiveStarted || _disposed || _cancelled) return;
    _fallingBack = true;
    _fallbackTimer?.cancel();
    _fallbackTimer = null;
    onStatus(
      'Direct P2P blocked by NAT — switching to zero-storage encrypted relay…',
    );
    await _sig?.close();
    _sig = null;
    try {
      await _dc?.close();
    } catch (_) {}
    _dc = null;
    try {
      await _pc?.close();
    } catch (_) {}
    _pc = null;

    try {
      final relay = await _p2pConnectStreamRelay(
        invitation: invitation,
        role: 'receiver',
        frames: _frames,
      );
      if (_disposed || _cancelled) {
        await relay.close();
        return;
      }
      _channel = relay;
      await _onChannelOpen(relay);
    } catch (e) {
      if (!_disposed && !_cancelled) {
        onFailed(
          'Could not connect directly or via encrypted relay. ${e.toString().replaceFirst('SocketException: ', '')}',
        );
      }
    }
  }

  Future<void> _onChannelOpen(_P2pBinaryChannel channel) async {
    if (_receiveStarted || _disposed) return;
    _receiveStarted = true;
    final pc = _pc;
    final startedAt = DateTime.now();
    RandomAccessFile? output;
    bool deletePartial = false;

    // Close blind signaling WebSocket immediately once link is open!
    unawaited(_sig?.close());
    _sig = null;

    try {
      _pathLabel = channel.isRelay
          ? 'Encrypted Relay (WSS TLS 1.3)'
          : (pc != null
              ? await _p2pDescribeConnectionPath(pc)
              : 'Direct P2P (Encrypted)');
      if (!_disposed) onPath(_pathLabel);

      // Prepare resumable partial file aligned to 64 KB blocks
      final directory = await _airReceiveDirectory();
      final partialName =
          '.${_airSafeFileName(invitation.fileName)}.${invitation.sha256Hash.substring(0, 10)}.cst_p2p.part';
      final partial = File(
        '${directory.path}${Platform.pathSeparator}$partialName',
      );
      _partialPath = partial.path;
      int offset = 0;
      if (await partial.exists()) {
        offset = await partial.length();
        if (offset > invitation.fileSize) {
          await partial.delete();
          offset = 0;
        }
        final aligned = offset - (offset % _p2pShareChunkSize);
        if (aligned != offset) {
          final handle = await partial.open(mode: FileMode.writeOnlyAppend);
          await handle.truncate(aligned);
          await handle.close();
          offset = aligned;
        }
      }
      if (!_disposed && offset > 0) {
        onProgress(
          offset,
          invitation.fileSize == 0 ? 1 : offset / invitation.fileSize,
          0,
        );
      }

      // 1. Send authenticated `hello` with fresh X25519 ephemeral keypair
      final rxEph = await _p2pX25519.newKeyPair();
      final rxPubBytes = (await rxEph.extractPublicKey()).bytes;
      final rxNonce = _airRandomBytes(16);

      await channel.send(
        _p2pPackControl(
          <String, dynamic>{
            'type': 'hello',
            'session': invitation.sessionId,
            'rx_eph_pub': _airBase64UrlEncode(rxPubBytes),
            'rx_nonce': _airBase64UrlEncode(rxNonce),
            'offset': offset,
          },
          invitation.pskControlKey,
        ),
      );

      // 2. Receive sender's `key_offer` and derive matching forward-secret keys
      final keyOffer = _p2pUnpackControl(
        await _frames.next(timeout: const Duration(seconds: 25)),
        invitation.pskControlKey,
      );
      if (keyOffer['type'] != 'key_offer' ||
          keyOffer['session'] != invitation.sessionId) {
        throw const FormatException('Invalid sender key offer.');
      }
      final txPubB64 = keyOffer['tx_eph_pub'];
      final prefixB64 = keyOffer['nonce_prefix'];
      if (txPubB64 is! String || prefixB64 is! String) {
        throw const FormatException('Incomplete key exchange offer.');
      }
      final txPubBytes = _airBase64UrlDecode(txPubB64);
      final noncePrefix = _airBase64UrlDecode(prefixB64);
      if (txPubBytes.length != 32 || noncePrefix.length != 4) {
        throw const FormatException('Invalid X25519 key or nonce prefix.');
      }

      final keys = await _P2pDerivedSessionKeys.derive(
        invitation: invitation,
        localEph: rxEph,
        remoteEphPubBytes: txPubBytes,
        senderEphPubBytes: txPubBytes,
        receiverEphPubBytes: rxPubBytes,
        receiverNonce: rxNonce,
      );
      if (!_disposed) {
        onApprovalCode(keys.approvalCode);
        onStatus(
          'Tell the sender this 6-digit code. They must tap Approve to start streaming.',
        );
      }

      // 3. Wait for sender approval & authenticated `start` frame
      final start = _p2pUnpackControl(
        await _frames.next(timeout: const Duration(seconds: 85)),
        keys.controlKey,
      );
      if (start['type'] == 'error') {
        throw StateError(start['message']?.toString() ?? 'Sender rejected transfer.');
      }
      if (start['type'] != 'start' ||
          start['session'] != invitation.sessionId ||
          start['file_size'] != invitation.fileSize ||
          start['sha256'] != invitation.sha256Hash ||
          start['chunk_size'] != _p2pShareChunkSize ||
          start['offset'] != offset) {
        throw const FormatException('Sender transfer details do not match invite.');
      }

      // 4. Hash existing partial bytes before resuming
      final accumulator = _AirSha256Accumulator();
      if (offset > 0) {
        onStatus('Verifying partial saved blocks before resuming…');
        await for (final chunk in partial.openRead(0, offset)) {
          if (_cancelled || _disposed) {
            throw const FileSystemException('Transfer cancelled.');
          }
          accumulator.add(chunk);
        }
      }

      // 5. Real-time per-chunk decryption + Poly1305 verification straight to disk
      output = await partial.open(mode: FileMode.writeOnlyAppend);
      await output.setPosition(offset);
      final secretKey = SecretKey(keys.dataKey);
      int expectedSeq = offset ~/ _p2pShareChunkSize;
      int received = offset;
      int bytesSinceUpdate = 0;
      DateTime speedAt = DateTime.now();
      bool completeReceived = false;

      onStatus('Receiving & decrypting live 64 KB blocks ($_pathLabel)…');

      while (!completeReceived) {
        if (_cancelled || _disposed) {
          throw const FileSystemException('Transfer cancelled.');
        }
        final frame = await _frames.next(timeout: const Duration(seconds: 60));
        if (frame[0] == _p2pCtrlFrame) {
          final ctrl = _p2pUnpackControl(frame, keys.controlKey);
          if (ctrl['type'] == 'error') {
            throw StateError(ctrl['message']?.toString() ?? 'Sender stopped transfer.');
          }
          if (ctrl['type'] == 'complete') {
            if (received != invitation.fileSize ||
                ctrl['bytes'] != invitation.fileSize ||
                ctrl['sha256'] != invitation.sha256Hash) {
              throw const FormatException('Sender finished before all bytes arrived.');
            }
            completeReceived = true;
            continue;
          }
          throw const FormatException('Unexpected control message.');
        }

        final block = _p2pUnpackData(frame);
        if (block.sequence != expectedSeq ||
            received + block.plainLength > invitation.fileSize) {
          deletePartial = true;
          throw const FormatException('Encrypted blocks arrived out of order.');
        }
        final nonce = _airNonce(noncePrefix, block.sequence);
        List<int> clear;
        try {
          clear = await _airShareCipher.decrypt(
            SecretBox(
              block.cipherText,
              nonce: nonce,
              mac: Mac(block.mac),
            ),
            secretKey: secretKey,
            aad: utf8.encode(
              'v3:${invitation.sessionId}:${block.sequence}:${block.plainLength}',
            ),
          );
        } on SecretBoxAuthenticationError {
          deletePartial = true;
          throw const FormatException(
            'Tampering detected — an encrypted block failed authentication. Partial file deleted.',
          );
        }
        if (clear.length != block.plainLength) {
          deletePartial = true;
          throw const FormatException('Decrypted block length mismatch.');
        }

        await output.writeFrom(clear);
        accumulator.add(clear);
        received += clear.length;
        expectedSeq++;
        bytesSinceUpdate += clear.length;

        final now = DateTime.now();
        final elapsed = now.difference(speedAt).inMilliseconds;
        if (elapsed >= 220 || received == invitation.fileSize) {
          final speed = elapsed > 0 ? bytesSinceUpdate * 1000 / elapsed : 0.0;
          bytesSinceUpdate = 0;
          speedAt = now;
          if (!_disposed) {
            onProgress(
              received,
              invitation.fileSize == 0 ? 1 : received / invitation.fileSize,
              speed,
            );
          }
        }
      }

      // 6. Full-file SHA-256 verification
      await output.flush();
      await output.close();
      output = null;
      final calculatedHash = await accumulator.close();
      if (calculatedHash.toLowerCase() != invitation.sha256Hash) {
        deletePartial = true;
        try {
          await channel.send(
            _p2pPackControl(
              {'type': 'integrity_failed', 'sha256': calculatedHash},
              keys.controlKey,
            ),
          );
        } catch (_) {}
        throw const FormatException(
          'SHA-256 mismatch — the received file was deleted for safety.',
        );
      }

      final finalPath = await _airUniqueFinalPath(directory, invitation.fileName);
      final finalFile = await partial.rename(finalPath);
      _partialPath = null;

      try {
        await channel.send(
          _p2pPackControl(
            {'type': 'verified', 'sha256': calculatedHash},
            keys.controlKey,
          ),
        );
      } catch (_) {}

      onStatus('SHA-256 verified. Saving to Gallery / shared storage…');
      _AirPublishedFile? published;
      Object? publishError;
      try {
        published = await _AirMediaStore.publishVerifiedFile(
          source: finalFile,
          fileName: invitation.fileName,
        );
      } catch (e) {
        publishError = e;
      }

      File? privateFile = finalFile;
      if (published != null) {
        try {
          await finalFile.delete();
          privateFile = null;
        } catch (_) {}
      }

      final duration = DateTime.now().difference(startedAt);
      final transferred = invitation.fileSize - offset;
      final avgSpeed = duration.inMilliseconds > 0
          ? transferred * 1000 / duration.inMilliseconds
          : 0.0;
      await _airSaveTransferHistory(
        direction: 'received',
        fileName: invitation.fileName,
        fileSize: invitation.fileSize,
        hash: invitation.sha256Hash,
        duration: duration,
        averageBytesPerSecond: avgSpeed,
        resumedBytes: offset,
        internetUsed: true,
        encryptionLabel: channel.isRelay
            ? 'TLS 1.3 + X25519 + ChaCha20-Poly1305'
            : 'DTLS 1.3 + X25519 + ChaCha20-Poly1305',
        connectionPath: _pathLabel,
      );

      if (!_disposed) {
        onComplete(
          privateFile: privateFile,
          published: published,
          savedPath: published?.location ?? finalFile.path,
          resumedBytes: offset,
          publishError: publishError,
        );
      }
    } catch (e) {
      if (deletePartial && _partialPath != null) {
        try {
          final p = File(_partialPath!);
          if (await p.exists()) await p.delete();
        } catch (_) {}
        _partialPath = null;
      }
      if (!_disposed && !_cancelled) {
        onFailed(e.toString().replaceFirst('Exception: ', '').replaceFirst('FormatException: ', ''));
      }
    } finally {
      try {
        await output?.close();
      } catch (_) {}
      await dispose();
    }
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _cancelled = true;
    _fallbackTimer?.cancel();
    _fallbackTimer = null;
    _frames.close();
    await _sig?.close();
    _sig = null;
    await _channel?.close();
    _channel = null;
    try {
      await _dc?.close();
    } catch (_) {}
    _dc = null;
    try {
      await _pc?.close();
    } catch (_) {}
    _pc = null;
  }
}
