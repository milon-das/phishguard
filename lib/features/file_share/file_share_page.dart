part of cybersecurity_toolkit;

class OfflineFileSharePage extends StatefulWidget {
  const OfflineFileSharePage({super.key});

  @override
  State<OfflineFileSharePage> createState() => _OfflineFileSharePageState();
}

class _OfflineFileSharePageState extends State<OfflineFileSharePage> {
  _AirShareMode _mode = _AirShareMode.send;

  File? _sendFile;
  String? _sendFileName;
  int _sendFileSize = 0;
  String? _sendHash;
  double _hashProgress = 0;
  bool _hashing = false;
  ServerSocket? _server;
  StreamSubscription<Socket>? _serverSubscription;
  Socket? _senderSocket;
  Timer? _sessionTimer;
  _AirShareInvitation? _senderInvitation;
  String? _qrPayload;
  String _senderStatus = 'Choose one file to create a private offline session.';
  String? _senderApprovalCode;
  Completer<bool>? _senderApprovalCompleter;
  bool _sending = false;
  bool _senderComplete = false;
  double _sendProgress = 0;
  double _sendSpeed = 0;
  int _sentBytes = 0;

  _AirShareInvitation? _receiverInvitation;
  Uint8List? _receiverNonce;
  Socket? _receiverSocket;
  bool _receiving = false;
  bool _receiverComplete = false;
  double _receiveProgress = 0;
  double _receiveSpeed = 0;
  int _receivedBytes = 0;
  int _receiverResumeOffset = 0;
  String _receiverStatus = 'Scan the sender QR code to begin.';
  String? _receiverApprovalCode;
  File? _receivedFile;
  String? _receivedPath;
  String? _receivedPublicUri;
  String? _receivedPublicMimeType;
  String? _receivedPublicCategory;
  String? _partialPath;

  int _operation = 0;
  bool _cancelRequested = false;

  bool get _busy => _hashing || _sending || _receiving;

  @override
  void dispose() {
    _operation++;
    _cancelRequested = true;
    _senderApprovalCompleter?.complete(false);
    _senderApprovalCompleter = null;
    _sessionTimer?.cancel();
    _serverSubscription?.cancel();
    _server?.close();
    _senderSocket?.destroy();
    _receiverSocket?.destroy();
    super.dispose();
  }

  void _setMode(_AirShareMode mode) {
    if (_busy || _mode == mode) return;
    setState(() => _mode = mode);
  }

  Future<void> _prepareSendFile() async {
    if (_busy) return;
    final result = await FilePicker.platform.pickFiles(
      type: FileType.any,
      allowMultiple: false,
      withData: false,
      withReadStream: false,
      readSequential: true,
    );
    if (result == null || result.files.isEmpty) return;
    final selected = result.files.single;
    if (selected.path == null) {
      _showMessage('Choose a file stored locally on this device.', error: true);
      return;
    }

    await _stopSender(clearSelection: false, updateUi: false);
    final operation = ++_operation;
    final file = File(selected.path!);
    if (!await file.exists()) {
      _showMessage('The selected file is no longer available.', error: true);
      return;
    }

    setState(() {
      _cancelRequested = false;
      _sendFile = file;
      _sendFileName = _airSafeFileName(selected.name);
      _sendFileSize = selected.size;
      _sendHash = null;
      _hashProgress = 0;
      _hashing = true;
      _senderComplete = false;
      _senderStatus = 'Calculating the file fingerprint on this device…';
      _qrPayload = null;
      _senderInvitation = null;
    });

    try {
      final actualSize = await file.length();
      final hash = await _airHashFile(
        file,
        onProgress: (progress) {
          if (!mounted || operation != _operation) return;
          final rounded = (progress * 100).floor();
          final previous = (_hashProgress * 100).floor();
          if (rounded != previous) setState(() => _hashProgress = progress);
        },
      );
      if (!mounted || operation != _operation) return;
      setState(() {
        _sendFileSize = actualSize;
        _sendHash = hash;
        _hashProgress = 1;
        _hashing = false;
      });
      await _startSenderSession(operation);
    } catch (error) {
      if (!mounted || operation != _operation) return;
      setState(() {
        _hashing = false;
        _senderStatus = 'Could not prepare this file.';
      });
      _showMessage(_friendlyShareError(error), error: true);
    }
  }

  Future<void> _startSenderSession(int operation) async {
    final file = _sendFile;
    final fileName = _sendFileName;
    final hash = _sendHash;
    if (file == null || fileName == null || hash == null) return;

    final localIp = await _airFindPrivateIpv4();
    if (!mounted || operation != _operation) return;
    if (localIp == null) {
      setState(() {
        _senderStatus =
            'Connect both phones to the same Wi-Fi or one phone hotspot, then try again.';
      });
      return;
    }

    try {
      final server = await ServerSocket.bind(
        InternetAddress(localIp),
        0,
        shared: false,
      );
      if (!mounted || operation != _operation) {
        await server.close();
        return;
      }

      final invitation = _AirShareInvitation(
        sessionId: _airBase64UrlEncode(_airRandomBytes(9)),
        host: localIp,
        port: server.port,
        token: _airBase64UrlEncode(_airRandomBytes(24)),
        keyBytes: _airRandomBytes(32),
        fileName: fileName,
        fileSize: _sendFileSize,
        sha256Hash: hash,
        expiresAt: DateTime.now().add(_airShareSessionLifetime),
      );

      _server = server;
      _senderInvitation = invitation;
      _qrPayload = invitation.encode();
      _senderStatus =
          'Keep this page open. The receiver scans the QR code and you approve the matching code.';
      _serverSubscription = server.listen((socket) {
        unawaited(_handleSenderConnection(socket, operation));
      });
      _sessionTimer = Timer(_airShareSessionLifetime, () {
        if (!mounted || operation != _operation || _sending) return;
        unawaited(_stopSender(clearSelection: false));
        setState(() {
          _qrPayload = null;
          _senderInvitation = null;
          _senderStatus =
              'This QR session expired. Tap Create new QR to continue.';
        });
      });
      setState(() {});
    } catch (error) {
      if (!mounted || operation != _operation) return;
      setState(() {
        _senderStatus = 'Could not open a local File Share session.';
      });
      _showMessage(_friendlyShareError(error), error: true);
    }
  }

  Future<void> _handleSenderConnection(Socket socket, int operation) async {
    if (_senderSocket != null ||
        _senderInvitation == null ||
        operation != _operation) {
      try {
        await _airSendControl(socket, <String, dynamic>{
          'type': 'error',
          'message': 'This sender is already busy.',
        });
      } catch (_) {}
      socket.destroy();
      return;
    }

    _senderSocket = socket;
    socket.setOption(SocketOption.tcpNoDelay, true);
    final reader = _AirSocketReader(socket);
    final invitation = _senderInvitation!;
    RandomAccessFile? input;
    final startedAt = DateTime.now();
    int resumeOffset = 0;
    bool consumeSession = false;
    bool approvalTimedOut = false;

    try {
      final hello = _airDecodeAuthenticatedControl(
        await reader.readFrame().timeout(const Duration(seconds: 20)),
        invitation.keyBytes,
      );
      if (hello['type'] != 'hello' ||
          hello['session'] != invitation.sessionId ||
          hello['token'] != invitation.token) {
        throw const FormatException(
            'The receiver did not provide a valid one-time token.');
      }
      if (DateTime.now().isAfter(invitation.expiresAt)) {
        throw const FormatException('This sharing session has expired.');
      }

      final nonceValue = hello['receiver_nonce'];
      final requestedOffset = hello['offset'];
      if (nonceValue is! String || requestedOffset is! int) {
        throw const FormatException('The receiver handshake is incomplete.');
      }
      final receiverNonce = _airBase64UrlDecode(nonceValue);
      if (receiverNonce.length != 16 ||
          requestedOffset < 0 ||
          requestedOffset > invitation.fileSize ||
          requestedOffset % _airShareChunkSize != 0) {
        throw const FormatException('The receiver resume position is invalid.');
      }
      resumeOffset = requestedOffset;
      // From this point, the peer proved possession of the one-time QR key.
      // A valid attempt consumes the one-time session whether approved or not.
      consumeSession = true;

      final code = _airApprovalCode(
        invitation.keyBytes,
        receiverNonce,
        invitation.sessionId,
      );
      final approval = Completer<bool>();
      _senderApprovalCompleter = approval;
      if (mounted && operation == _operation) {
        setState(() {
          _senderApprovalCode = code;
          _senderStatus =
              'Compare this code with the receiver. Approve only when both phones show the same code.';
        });
      }

      final approved = await approval.future.timeout(
        const Duration(seconds: 60),
        onTimeout: () {
          approvalTimedOut = true;
          return false;
        },
      );
      _senderApprovalCompleter = null;
      if (!approved || operation != _operation || _cancelRequested) {
        final message = _cancelRequested || operation != _operation
            ? 'The sender cancelled the transfer.'
            : approvalTimedOut
                ? 'Approval timed out. Create a new QR and try again.'
                : 'The sender rejected the transfer.';
        if (mounted && operation == _operation) {
          setState(() {
            _senderApprovalCode = null;
            _senderStatus = message;
          });
        }
        await _airSendAuthenticatedControl(
          socket,
          invitation.keyBytes,
          <String, dynamic>{'type': 'error', 'message': message},
        );
        return;
      }

      final noncePrefix = _airRandomBytes(4);
      await _airSendAuthenticatedControl(
        socket,
        invitation.keyBytes,
        <String, dynamic>{
          'type': 'start',
          'session': invitation.sessionId,
          'file_name': invitation.fileName,
          'file_size': invitation.fileSize,
          'sha256': invitation.sha256Hash,
          'chunk_size': _airShareChunkSize,
          'offset': resumeOffset,
          'nonce_prefix': _airBase64UrlEncode(noncePrefix),
          'cipher': 'ChaCha20-Poly1305',
        },
      );

      if (mounted && operation == _operation) {
        setState(() {
          _senderApprovalCode = null;
          _sending = true;
          _sentBytes = resumeOffset;
          _sendProgress =
              invitation.fileSize == 0 ? 1 : resumeOffset / invitation.fileSize;
          _sendSpeed = 0;
          _senderStatus = resumeOffset > 0
              ? 'Receiver approved. Resuming the encrypted transfer…'
              : 'Receiver approved. Sending encrypted blocks directly…';
        });
      }

      input = await _sendFile!.open(mode: FileMode.read);
      await input.setPosition(resumeOffset);
      final secretKey = SecretKey(invitation.keyBytes);
      int sequence = resumeOffset ~/ _airShareChunkSize;
      int sent = resumeOffset;
      int bytesSinceSpeedUpdate = 0;
      DateTime speedUpdatedAt = DateTime.now();
      int flushCounter = 0;

      while (sent < invitation.fileSize) {
        if (_cancelRequested || operation != _operation) {
          throw const FileSystemException('Transfer cancelled.');
        }
        final remaining = invitation.fileSize - sent;
        final clearText =
            await input.read(math.min(_airShareChunkSize, remaining));
        if (clearText.isEmpty) {
          throw const FileSystemException(
              'The selected file changed during transfer.');
        }

        final nonce = _airNonce(noncePrefix, sequence);
        final secretBox = await _airShareCipher.encrypt(
          clearText,
          secretKey: secretKey,
          nonce: nonce,
          aad: _airAad(invitation.sessionId, sequence, clearText.length),
        );
        final payload = _airEncodeDataFrame(
          sequence: sequence,
          plainLength: clearText.length,
          mac: secretBox.mac.bytes,
          cipherText: secretBox.cipherText,
        );
        _airAddFrame(socket, _airShareDataFrame, payload);
        flushCounter++;
        if (flushCounter >= 4) {
          await socket.flush();
          flushCounter = 0;
        }

        sent += clearText.length;
        bytesSinceSpeedUpdate += clearText.length;
        sequence++;
        final now = DateTime.now();
        final elapsed = now.difference(speedUpdatedAt).inMilliseconds;
        if (elapsed >= 250 || sent == invitation.fileSize) {
          final speed =
              elapsed > 0 ? bytesSinceSpeedUpdate * 1000 / elapsed : 0.0;
          bytesSinceSpeedUpdate = 0;
          speedUpdatedAt = now;
          if (mounted && operation == _operation) {
            setState(() {
              _sentBytes = sent;
              _sendProgress =
                  invitation.fileSize == 0 ? 1 : sent / invitation.fileSize;
              _sendSpeed = speed;
            });
          }
        }
      }
      await socket.flush();
      await _airSendAuthenticatedControl(
        socket,
        invitation.keyBytes,
        <String, dynamic>{
          'type': 'complete',
          'sha256': invitation.sha256Hash,
          'bytes': invitation.fileSize,
        },
      );

      if (mounted && operation == _operation) {
        setState(() {
          _senderStatus =
              'File sent. Waiting for the receiver to verify SHA-256…';
        });
      }

      final acknowledgement = _airDecodeAuthenticatedControl(
        await reader.readFrame().timeout(const Duration(seconds: 45)),
        invitation.keyBytes,
      );
      if (acknowledgement['type'] != 'verified' ||
          acknowledgement['sha256'] != invitation.sha256Hash) {
        throw const FormatException('The receiver could not verify the file.');
      }

      final duration = DateTime.now().difference(startedAt);
      final transferredBytes = invitation.fileSize - resumeOffset;
      final averageSpeed = duration.inMilliseconds > 0
          ? transferredBytes * 1000 / duration.inMilliseconds
          : 0.0;
      await _airSaveTransferHistory(
        direction: 'sent',
        fileName: invitation.fileName,
        fileSize: invitation.fileSize,
        hash: invitation.sha256Hash,
        duration: duration,
        averageBytesPerSecond: averageSpeed,
        resumedBytes: resumeOffset,
      );

      if (mounted && operation == _operation) {
        setState(() {
          _sending = false;
          _senderComplete = true;
          _sendProgress = 1;
          _senderStatus =
              'Transfer complete. The receiver verified the full SHA-256 fingerprint.';
        });
      }
    } catch (error) {
      if (mounted && operation == _operation && !_cancelRequested) {
        setState(() {
          _sending = false;
          _senderApprovalCode = null;
          _senderStatus = _friendlyShareError(error);
        });
      }
      try {
        final errorData = <String, dynamic>{
          'type': 'error',
          'message': _friendlyShareError(error),
        };
        if (consumeSession) {
          await _airSendAuthenticatedControl(
            socket,
            invitation.keyBytes,
            errorData,
          );
        } else {
          await _airSendControl(socket, errorData);
        }
      } catch (_) {}
    } finally {
      await input?.close();
      await reader.dispose();
      socket.destroy();
      _senderSocket = null;
      _senderApprovalCompleter = null;

      if (consumeSession) {
        _sessionTimer?.cancel();
        _sessionTimer = null;
        await _serverSubscription?.cancel();
        _serverSubscription = null;
        await _server?.close();
        _server = null;
        if (mounted && operation == _operation) {
          setState(() {
            _qrPayload = null;
            _senderInvitation = null;
            _sending = false;
            _senderApprovalCode = null;
          });
        }
      } else if (mounted && operation == _operation) {
        // Random LAN connections and malformed handshakes must not consume
        // a valid QR session. Keep listening for the intended receiver.
        setState(() {
          _sending = false;
          _senderApprovalCode = null;
          _senderStatus =
              'An unverified local connection was blocked. The QR is still active.';
        });
      }
    }
  }

  void _answerApproval(bool approved) {
    final completer = _senderApprovalCompleter;
    if (completer == null || completer.isCompleted) return;
    completer.complete(approved);
    if (!approved) {
      setState(() {
        _senderApprovalCode = null;
        _senderStatus =
            'Receiver rejected. Create a new QR when you are ready.';
      });
    }
  }

  Future<void> _createNewQr() async {
    if (_busy || _sendFile == null || _sendHash == null) return;
    await _stopSender(clearSelection: false, updateUi: false);
    final operation = ++_operation;
    setState(() {
      _cancelRequested = false;
      _senderComplete = false;
      _sendProgress = 0;
      _sentBytes = 0;
      _sendSpeed = 0;
      _senderStatus = 'Creating a fresh one-time session…';
    });
    await _startSenderSession(operation);
  }

  Future<void> _stopSender({
    required bool clearSelection,
    bool updateUi = true,
  }) async {
    _cancelRequested = true;
    _operation++;
    final approval = _senderApprovalCompleter;
    if (approval != null && !approval.isCompleted) approval.complete(false);
    _senderApprovalCompleter = null;
    _sessionTimer?.cancel();
    _sessionTimer = null;
    await _serverSubscription?.cancel();
    _serverSubscription = null;
    await _server?.close();
    _server = null;
    _senderSocket?.destroy();
    _senderSocket = null;
    if (updateUi && mounted) {
      setState(() {
        _hashing = false;
        _sending = false;
        _senderApprovalCode = null;
        _qrPayload = null;
        _senderInvitation = null;
        _senderStatus = clearSelection
            ? 'Choose one file to create a private offline session.'
            : 'Session stopped. Create a new QR to share this file again.';
        if (clearSelection) {
          _sendFile = null;
          _sendFileName = null;
          _sendFileSize = 0;
          _sendHash = null;
          _hashProgress = 0;
          _senderComplete = false;
          _sendProgress = 0;
          _sendSpeed = 0;
          _sentBytes = 0;
        }
      });
    }
  }

  Future<void> _scanReceiverCode() async {
    if (_busy) return;
    final raw = await Navigator.push<String>(
      context,
      MaterialPageRoute(builder: (_) => const _FileShareQrScannerPage()),
    );
    if (!mounted || raw == null) return;
    try {
      final invitation = _AirShareInvitation.parse(raw);
      setState(() {
        _receiverInvitation = invitation;
        _receiverNonce = _airRandomBytes(16);
        _receiverApprovalCode = null;
        _receiverComplete = false;
        _receiveProgress = 0;
        _receivedBytes = 0;
        _receiveSpeed = 0;
        _receivedFile = null;
        _receivedPath = null;
        _receivedPublicUri = null;
        _receivedPublicMimeType = null;
        _receivedPublicCategory = null;
        _receiverResumeOffset = 0;
        _receiverStatus =
            'Review the file details, then start the direct encrypted transfer.';
      });
    } catch (error) {
      _showMessage(_friendlyShareError(error), error: true);
    }
  }

  Future<void> _startReceive() async {
    final invitation = _receiverInvitation;
    final receiverNonce = _receiverNonce;
    if (_busy || invitation == null || receiverNonce == null) return;
    if (DateTime.now().isAfter(invitation.expiresAt)) {
      _showMessage('This QR session has expired. Scan a new QR.', error: true);
      return;
    }

    final operation = ++_operation;
    _cancelRequested = false;
    RandomAccessFile? output;
    _AirSocketReader? reader;
    bool deletePartial = false;
    final startedAt = DateTime.now();

    setState(() {
      _receiving = true;
      _receiverComplete = false;
      _receiveProgress = 0;
      _receiveSpeed = 0;
      _receivedBytes = 0;
      _receiverApprovalCode = _airApprovalCode(
        invitation.keyBytes,
        receiverNonce,
        invitation.sessionId,
      );
      _receiverStatus = 'Preparing a safe local destination…';
    });

    try {
      final directory = await _airReceiveDirectory();
      final partialName =
          '.${_airSafeFileName(invitation.fileName)}.${invitation.sha256Hash.substring(0, 10)}.cybersecurity_toolkit.part';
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
        final aligned = offset - (offset % _airShareChunkSize);
        if (aligned != offset) {
          final partialHandle =
              await partial.open(mode: FileMode.writeOnlyAppend);
          await partialHandle.truncate(aligned);
          await partialHandle.close();
          offset = aligned;
        }
      }
      _receiverResumeOffset = offset;
      if (mounted && operation == _operation) {
        setState(() {
          _receivedBytes = offset;
          _receiveProgress =
              invitation.fileSize == 0 ? 1 : offset / invitation.fileSize;
          _receiverStatus = offset > 0
              ? 'Found ${_airFormatBytes(offset)} from an interrupted transfer. Connecting to resume…'
              : 'Connecting directly to the sender on the local network…';
        });
      }

      final socket = await Socket.connect(
        invitation.host,
        invitation.port,
        timeout: const Duration(seconds: 15),
      );
      if (operation != _operation || _cancelRequested) {
        socket.destroy();
        return;
      }
      _receiverSocket = socket;
      socket.setOption(SocketOption.tcpNoDelay, true);
      reader = _AirSocketReader(socket);

      await _airSendAuthenticatedControl(
        socket,
        invitation.keyBytes,
        <String, dynamic>{
          'type': 'hello',
          'session': invitation.sessionId,
          'token': invitation.token,
          'receiver_nonce': _airBase64UrlEncode(receiverNonce),
          'offset': offset,
        },
      );
      if (mounted && operation == _operation) {
        setState(() {
          _receiverStatus =
              'Show the 6-digit code to the sender. The sender must tap Approve.';
        });
      }

      final startMessage = _airDecodeAuthenticatedControl(
        await reader.readFrame().timeout(const Duration(seconds: 75)),
        invitation.keyBytes,
      );
      if (startMessage['type'] == 'error') {
        throw StateError(startMessage['message']?.toString() ??
            'The sender rejected the transfer.');
      }
      if (startMessage['type'] != 'start' ||
          startMessage['session'] != invitation.sessionId ||
          startMessage['file_size'] != invitation.fileSize ||
          startMessage['sha256'] != invitation.sha256Hash ||
          startMessage['chunk_size'] != _airShareChunkSize ||
          startMessage['offset'] != offset) {
        throw const FormatException(
            'The sender details do not match the QR code.');
      }
      final prefixValue = startMessage['nonce_prefix'];
      if (prefixValue is! String) {
        throw const FormatException(
            'The encrypted transfer header is incomplete.');
      }
      final noncePrefix = _airBase64UrlDecode(prefixValue);
      if (noncePrefix.length != 4) {
        throw const FormatException('The encrypted transfer nonce is invalid.');
      }

      final accumulator = _AirSha256Accumulator();
      if (offset > 0) {
        if (mounted && operation == _operation) {
          setState(() => _receiverStatus =
              'Checking the saved partial data before resuming…');
        }
        await for (final chunk in partial.openRead(0, offset)) {
          if (_cancelRequested || operation != _operation) {
            throw const FileSystemException('Transfer cancelled.');
          }
          accumulator.add(chunk);
        }
      }

      output = await partial.open(mode: FileMode.writeOnlyAppend);
      await output.setPosition(offset);
      final secretKey = SecretKey(invitation.keyBytes);
      int expectedSequence = offset ~/ _airShareChunkSize;
      int received = offset;
      int bytesSinceSpeedUpdate = 0;
      DateTime speedUpdatedAt = DateTime.now();
      bool completeFrameReceived = false;

      if (mounted && operation == _operation) {
        setState(() {
          _receiverStatus = offset > 0
              ? 'Resuming encrypted file blocks…'
              : 'Receiving encrypted file blocks directly…';
        });
      }

      while (!completeFrameReceived) {
        if (_cancelRequested || operation != _operation) {
          throw const FileSystemException('Transfer cancelled.');
        }
        final frame = await reader.readFrame().timeout(
              const Duration(seconds: 60),
            );
        if (frame.type == _airShareControlFrame) {
          final control = _airDecodeAuthenticatedControl(
            frame,
            invitation.keyBytes,
          );
          if (control['type'] == 'error') {
            throw StateError(control['message']?.toString() ??
                'The sender stopped the transfer.');
          }
          if (control['type'] == 'complete') {
            if (received != invitation.fileSize ||
                control['bytes'] != invitation.fileSize ||
                control['sha256'] != invitation.sha256Hash) {
              throw const FormatException(
                  'The sender ended the transfer before all bytes arrived.');
            }
            completeFrameReceived = true;
            continue;
          }
          throw const FormatException(
              'Unexpected control message during transfer.');
        }

        final block = _airDecodeDataFrame(frame);
        if (block.sequence != expectedSequence ||
            received + block.plainLength > invitation.fileSize) {
          throw const FormatException('Encrypted blocks arrived out of order.');
        }
        final nonce = _airNonce(noncePrefix, block.sequence);
        List<int> clearText;
        try {
          clearText = await _airShareCipher.decrypt(
            SecretBox(
              block.cipherText,
              nonce: nonce,
              mac: Mac(block.mac),
            ),
            secretKey: secretKey,
            aad: _airAad(
              invitation.sessionId,
              block.sequence,
              block.plainLength,
            ),
          );
        } on SecretBoxAuthenticationError {
          deletePartial = true;
          throw const FormatException(
              'An encrypted block failed authentication.');
        }
        if (clearText.length != block.plainLength) {
          deletePartial = true;
          throw const FormatException(
              'A decrypted block has the wrong length.');
        }

        await output.writeFrom(clearText);
        accumulator.add(clearText);
        received += clearText.length;
        expectedSequence++;
        bytesSinceSpeedUpdate += clearText.length;
        final now = DateTime.now();
        final elapsed = now.difference(speedUpdatedAt).inMilliseconds;
        if (elapsed >= 250 || received == invitation.fileSize) {
          final speed =
              elapsed > 0 ? bytesSinceSpeedUpdate * 1000 / elapsed : 0.0;
          bytesSinceSpeedUpdate = 0;
          speedUpdatedAt = now;
          if (mounted && operation == _operation) {
            setState(() {
              _receivedBytes = received;
              _receiveProgress =
                  invitation.fileSize == 0 ? 1 : received / invitation.fileSize;
              _receiveSpeed = speed;
            });
          }
        }
      }

      await output.flush();
      await output.close();
      output = null;
      final calculatedHash = await accumulator.close();
      if (calculatedHash.toLowerCase() != invitation.sha256Hash) {
        deletePartial = true;
        await _airSendAuthenticatedControl(
          socket,
          invitation.keyBytes,
          <String, dynamic>{
            'type': 'integrity_failed',
            'sha256': calculatedHash,
          },
        );
        throw const FormatException(
            'SHA-256 did not match. The received file was deleted.');
      }

      final finalPath =
          await _airUniqueFinalPath(directory, invitation.fileName);
      final finalFile = await partial.rename(finalPath);
      _partialPath = null;
      try {
        await _airSendAuthenticatedControl(
          socket,
          invitation.keyBytes,
          <String, dynamic>{
            'type': 'verified',
            'sha256': calculatedHash,
          },
        );
      } catch (_) {
        // The file is already complete and locally verified. A lost final ACK
        // should not make the receiver report a false transfer failure.
      }

      if (mounted && operation == _operation) {
        setState(() {
          _receiverStatus =
              'Integrity verified. Publishing the file to Gallery or shared storage…';
        });
      }

      _AirPublishedFile? publishedFile;
      Object? publishError;
      try {
        publishedFile = await _AirMediaStore.publishVerifiedFile(
          source: finalFile,
          fileName: invitation.fileName,
        );
      } catch (error) {
        publishError = error;
      }

      File? privateVerifiedFile = finalFile;
      if (publishedFile != null) {
        try {
          await finalFile.delete();
          privateVerifiedFile = null;
        } catch (_) {
          // The public copy is already safe and visible. Keep the private copy
          // only when Android cannot remove it immediately.
        }
      }

      final duration = DateTime.now().difference(startedAt);
      final transferredBytes = invitation.fileSize - offset;
      final averageSpeed = duration.inMilliseconds > 0
          ? transferredBytes * 1000 / duration.inMilliseconds
          : 0.0;
      await _airSaveTransferHistory(
        direction: 'received',
        fileName: invitation.fileName,
        fileSize: invitation.fileSize,
        hash: invitation.sha256Hash,
        duration: duration,
        averageBytesPerSecond: averageSpeed,
        resumedBytes: offset,
      );

      if (mounted && operation == _operation) {
        final published = publishedFile;
        final isGalleryMedia =
            published?.category == 'image' || published?.category == 'video';
        setState(() {
          _receiving = false;
          _receiverComplete = true;
          _receiverApprovalCode = null;
          _receiveProgress = 1;
          _receivedBytes = invitation.fileSize;
          _receivedFile = privateVerifiedFile;
          _receivedPublicUri = published?.uri;
          _receivedPublicMimeType = published?.mimeType;
          _receivedPublicCategory = published?.category;
          _receivedPath = published?.location ?? finalFile.path;
          if (published != null) {
            _receiverStatus = isGalleryMedia
                ? 'Saved successfully to ${published.location}. It is now available to Gallery and other media apps.'
                : 'Saved successfully to ${published.location}. It is available in shared storage.';
          } else {
            _receiverStatus =
                'The file was received and verified, but Android could not publish it to shared storage. A private app copy was kept. ${_friendlyShareError(publishError ?? const FileSystemException('Unknown storage error.'))}';
          }
        });
      }
    } catch (error) {
      if (deletePartial && _partialPath != null) {
        try {
          final partial = File(_partialPath!);
          if (await partial.exists()) await partial.delete();
        } catch (_) {}
        _partialPath = null;
      }
      if (mounted && operation == _operation && !_cancelRequested) {
        setState(() {
          _receiving = false;
          _receiverApprovalCode = null;
          _receiverStatus = _friendlyShareError(error);
        });
      }
    } finally {
      try {
        await output?.close();
      } catch (_) {}
      await reader?.dispose();
      _receiverSocket?.destroy();
      _receiverSocket = null;
      if (mounted && operation == _operation) {
        setState(() {
          _receiving = false;
          if (_cancelRequested) {
            _receiverApprovalCode = null;
            _receiverStatus = _partialPath == null
                ? 'Transfer cancelled.'
                : 'Transfer cancelled. The partial file is kept for resume.';
          }
        });
      }
    }
  }

  void _cancelReceive() {
    if (!_receiving) return;
    _cancelRequested = true;
    _operation++;
    _receiverSocket?.destroy();
    _receiverSocket = null;
    setState(() {
      _receiving = false;
      _receiverApprovalCode = null;
      _receiverStatus =
          'Transfer cancelled. Any complete encrypted blocks are kept for resume.';
    });
  }

  void _resetReceiver() {
    if (_receiving) return;
    setState(() {
      _receiverInvitation = null;
      _receiverNonce = null;
      _receiverComplete = false;
      _receiverApprovalCode = null;
      _receiveProgress = 0;
      _receiveSpeed = 0;
      _receivedBytes = 0;
      _receiverResumeOffset = 0;
      _receiverStatus = 'Scan the sender QR code to begin.';
      _receivedFile = null;
      _receivedPath = null;
      _receivedPublicUri = null;
      _receivedPublicMimeType = null;
      _receivedPublicCategory = null;
    });
  }

  Future<void> _openReceivedFile() async {
    final uri = _receivedPublicUri;
    final mimeType = _receivedPublicMimeType;
    if (uri == null || mimeType == null) return;
    try {
      await _AirMediaStore.openPublishedFile(uri: uri, mimeType: mimeType);
    } catch (error) {
      _showMessage(_friendlyShareError(error), error: true);
    }
  }

  Future<void> _scanReceivedFile() async {
    File? file = _receivedFile;
    try {
      if ((file == null || !await file.exists()) &&
          _receivedPublicUri != null &&
          _receiverInvitation != null) {
        file = await _AirMediaStore.copyPublishedFileForScan(
          uri: _receivedPublicUri!,
          fileName: _receiverInvitation!.fileName,
        );
      }
      if (file == null || !await file.exists()) {
        throw const FileSystemException(
            'The received file is no longer available.');
      }
      final scanFile = file;
      if (!mounted) return;
      await Navigator.push(
        context,
        MaterialPageRoute(
          builder: (_) => ScanAttachmentPage(sharedFile: scanFile),
        ),
      );
    } catch (error) {
      _showMessage(_friendlyShareError(error), error: true);
    }
  }

  String _friendlyShareError(Object error) {
    final message = error
        .toString()
        .replaceFirst('Exception: ', '')
        .replaceFirst('Bad state: ', '')
        .replaceFirst('FormatException: ', '')
        .replaceFirst('FileSystemException: ', '')
        .trim();
    if (error is TimeoutException) {
      return 'The local connection timed out. Keep both phones awake and on the same Wi-Fi or hotspot.';
    }
    if (error is SocketException) {
      return 'Could not reach the other phone locally. Check that both phones use the same Wi-Fi or hotspot and keep Cybersecurity Toolkit open.';
    }
    if (_cancelRequested || message.toLowerCase().contains('cancelled')) {
      return 'Transfer cancelled.';
    }
    return message.isEmpty
        ? 'The local transfer could not be completed.'
        : message;
  }

  void _showMessage(String message, {bool error = false}) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor:
            error ? CyberPalette.danger : CyberPalette.surfaceRaised,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('File Share'),
        actions: [
          IconButton(
            tooltip: 'How offline sharing works',
            onPressed: _showHowItWorks,
            icon: const Icon(Icons.info_outline_rounded),
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: Container(
        decoration: const BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topCenter,
            end: Alignment.bottomCenter,
            colors: [CyberPalette.backgroundAlt, CyberPalette.background],
          ),
        ),
        child: SafeArea(
          top: false,
          child: ListView(
            padding: const EdgeInsets.fromLTRB(18, 18, 18, 32),
            children: [
              const _AirShareIntroCard(),
              const SizedBox(height: 16),
              _buildModeSelector(),
              const SizedBox(height: 16),
              if (_mode == _AirShareMode.send)
                _buildSendView()
              else
                _buildReceiveView(),
              const SizedBox(height: 18),
              const _AirSharePrivacyCard(),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildModeSelector() {
    return Container(
      padding: const EdgeInsets.all(5),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.72)),
      ),
      child: Row(
        children: [
          Expanded(
            child: _AirModeButton(
              selected: _mode == _AirShareMode.send,
              icon: Icons.upload_rounded,
              label: 'Send',
              onTap: _busy ? null : () => _setMode(_AirShareMode.send),
            ),
          ),
          const SizedBox(width: 6),
          Expanded(
            child: _AirModeButton(
              selected: _mode == _AirShareMode.receive,
              icon: Icons.download_rounded,
              label: 'Receive',
              onTap: _busy ? null : () => _setMode(_AirShareMode.receive),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSendView() {
    return Column(
      children: [
        _AirSharePanel(
          step: '1',
          title: 'Choose one file',
          subtitle:
              'Only the file you select can be requested in this session.',
          child: Column(
            children: [
              if (_sendFileName != null)
                _AirFileSummary(
                  icon: Icons.file_present_rounded,
                  fileName: _sendFileName!,
                  fileSize: _sendFileSize,
                  hash: _sendHash,
                ),
              if (_hashing) ...[
                const SizedBox(height: 14),
                LinearProgressIndicator(value: _hashProgress),
                const SizedBox(height: 8),
                Text(
                  'Creating SHA-256 fingerprint • ${(_hashProgress * 100).toStringAsFixed(0)}%',
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                  ),
                ),
              ],
              const SizedBox(height: 14),
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  onPressed: _busy ? null : _prepareSendFile,
                  icon: const Icon(Icons.folder_open_rounded),
                  label: Text(_sendFile == null
                      ? 'Select file'
                      : 'Choose another file'),
                ),
              ),
            ],
          ),
        ),
        if (_sendFile != null && !_hashing) ...[
          const SizedBox(height: 14),
          _AirSharePanel(
            step: '2',
            title: 'Pair the receiver',
            subtitle: _senderStatus,
            child: Column(
              children: [
                if (_qrPayload != null) ...[
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: Colors.white,
                      borderRadius: BorderRadius.circular(18),
                    ),
                    child: QrImageView(
                      data: _qrPayload!,
                      version: QrVersions.auto,
                      size:
                          math.min(MediaQuery.of(context).size.width - 92, 270),
                      backgroundColor: Colors.white,
                      eyeStyle: const QrEyeStyle(
                        eyeShape: QrEyeShape.square,
                        color: Colors.black,
                      ),
                      dataModuleStyle: const QrDataModuleStyle(
                        dataModuleShape: QrDataModuleShape.square,
                        color: Colors.black,
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                  const Text(
                    'QR expires after 10 minutes and works for one receiver.',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 12,
                    ),
                  ),
                ] else if (!_senderComplete) ...[
                  const SizedBox(height: 4),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      onPressed: _busy ? null : _createNewQr,
                      icon: const Icon(Icons.qr_code_2_rounded),
                      label: const Text('Create new QR'),
                    ),
                  ),
                ],
                if (_senderApprovalCode != null) ...[
                  const SizedBox(height: 16),
                  _AirApprovalCard(
                    code: _senderApprovalCode!,
                    isSender: true,
                    onApprove: () => _answerApproval(true),
                    onReject: () => _answerApproval(false),
                  ),
                ],
                if (_sending || _senderComplete) ...[
                  const SizedBox(height: 16),
                  _AirTransferProgress(
                    title: _senderComplete
                        ? 'Receiver verified'
                        : 'Sending locally',
                    progress: _sendProgress,
                    currentBytes: _sentBytes,
                    totalBytes: _sendFileSize,
                    speed: _sendSpeed,
                    complete: _senderComplete,
                  ),
                ],
                if (_qrPayload != null || _sending) ...[
                  const SizedBox(height: 12),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      onPressed: () => _stopSender(clearSelection: false),
                      icon: const Icon(Icons.stop_circle_outlined),
                      label: const Text('Stop session'),
                    ),
                  ),
                ],
                if (_senderComplete) ...[
                  const SizedBox(height: 12),
                  SizedBox(
                    width: double.infinity,
                    child: ElevatedButton.icon(
                      onPressed: _createNewQr,
                      icon: const Icon(Icons.refresh_rounded),
                      label: const Text('Share this file again'),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ],
    );
  }

  Widget _buildReceiveView() {
    final invitation = _receiverInvitation;
    return Column(
      children: [
        _AirSharePanel(
          step: '1',
          title: 'Scan sender QR',
          subtitle:
              'The QR carries a one-time local address and encryption key.',
          child: Column(
            children: [
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  onPressed: _busy ? null : _scanReceiverCode,
                  icon: const Icon(Icons.qr_code_scanner_rounded),
                  label: Text(invitation == null
                      ? 'Scan sender QR'
                      : 'Scan a different QR'),
                ),
              ),
              if (invitation != null) ...[
                const SizedBox(height: 14),
                _AirFileSummary(
                  icon: Icons.download_for_offline_rounded,
                  fileName: invitation.fileName,
                  fileSize: invitation.fileSize,
                  hash: invitation.sha256Hash,
                ),
              ],
            ],
          ),
        ),
        if (invitation != null) ...[
          const SizedBox(height: 14),
          _AirSharePanel(
            step: '2',
            title: 'Receive and verify',
            subtitle: _receiverStatus,
            child: Column(
              children: [
                if (_receiverApprovalCode != null)
                  _AirApprovalCard(
                    code: _receiverApprovalCode!,
                    isSender: false,
                  ),
                if (_receiving || _receiverComplete) ...[
                  if (_receiverApprovalCode != null) const SizedBox(height: 14),
                  _AirTransferProgress(
                    title: _receiverComplete
                        ? 'Integrity verified'
                        : 'Receiving locally',
                    progress: _receiveProgress,
                    currentBytes: _receivedBytes,
                    totalBytes: invitation.fileSize,
                    speed: _receiveSpeed,
                    complete: _receiverComplete,
                    resumedBytes: _receiverResumeOffset,
                  ),
                ],
                if (!_receiving && !_receiverComplete) ...[
                  const SizedBox(height: 12),
                  SizedBox(
                    width: double.infinity,
                    child: ElevatedButton.icon(
                      onPressed: _startReceive,
                      icon: const Icon(Icons.download_rounded),
                      label: const Text('Receive securely'),
                    ),
                  ),
                ],
                if (_receiving) ...[
                  const SizedBox(height: 12),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      onPressed: _cancelReceive,
                      icon: const Icon(Icons.stop_circle_outlined),
                      label: const Text('Cancel and keep partial file'),
                    ),
                  ),
                ],
                if (_receiverComplete) ...[
                  const SizedBox(height: 14),
                  if (_receivedPath != null)
                    _AirSavedPath(path: _receivedPath!),
                  const SizedBox(height: 12),
                  if (_receivedPublicUri != null) ...[
                    SizedBox(
                      width: double.infinity,
                      child: ElevatedButton.icon(
                        onPressed: _openReceivedFile,
                        icon: Icon(
                          _receivedPublicCategory == 'image' ||
                                  _receivedPublicCategory == 'video'
                              ? Icons.photo_library_rounded
                              : Icons.open_in_new_rounded,
                        ),
                        label: Text(
                          _receivedPublicCategory == 'image' ||
                                  _receivedPublicCategory == 'video'
                              ? 'Open in Gallery'
                              : 'Open saved file',
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                  ],
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      onPressed:
                          _receivedFile == null && _receivedPublicUri == null
                              ? null
                              : _scanReceivedFile,
                      icon: const Icon(Icons.security_rounded),
                      label: const Text('Scan received file'),
                    ),
                  ),
                  const SizedBox(height: 8),
                  SizedBox(
                    width: double.infinity,
                    child: OutlinedButton.icon(
                      onPressed: _resetReceiver,
                      icon: const Icon(Icons.qr_code_scanner_rounded),
                      label: const Text('Receive another file'),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ],
    );
  }

  Future<void> _showHowItWorks() async {
    await showModalBottomSheet<void>(
      context: context,
      backgroundColor: CyberPalette.surface,
      showDragHandle: true,
      isScrollControlled: true,
      builder: (context) => const SafeArea(
        child: Padding(
          padding: EdgeInsets.fromLTRB(22, 4, 22, 28),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'How File Share works',
                style: TextStyle(
                  color: CyberPalette.textPrimary,
                  fontSize: 20,
                  fontWeight: FontWeight.w800,
                ),
              ),
              SizedBox(height: 14),
              _AirInfoRow(
                icon: Icons.wifi_tethering_rounded,
                title: 'Local connection only',
                text:
                    'Both phones use the same Wi-Fi or one phone hotspot. Internet, cloud storage and external servers are not used.',
              ),
              _AirInfoRow(
                icon: Icons.qr_code_2_rounded,
                title: 'Optical pairing',
                text:
                    'The QR code carries a one-time address, token and session key. The sender still approves a matching 6-digit code.',
              ),
              _AirInfoRow(
                icon: Icons.lock_rounded,
                title: 'Encrypted blocks',
                text:
                    'Each 256 KB block is authenticated with ChaCha20-Poly1305 before it crosses the local link.',
              ),
              _AirInfoRow(
                icon: Icons.verified_rounded,
                title: 'End-to-end integrity',
                text:
                    'The receiver accepts the file only when the final SHA-256 fingerprint matches the sender file.',
              ),
              _AirInfoRow(
                icon: Icons.restart_alt_rounded,
                title: 'Resume support',
                text:
                    'Completed blocks are kept as a hidden partial file so an interrupted transfer can continue after scanning a fresh QR.',
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _FileShareQrScannerPage extends StatefulWidget {
  const _FileShareQrScannerPage();

  @override
  State<_FileShareQrScannerPage> createState() =>
      _FileShareQrScannerPageState();
}

class _FileShareQrScannerPageState extends State<_FileShareQrScannerPage> {
  final MobileScannerController _controller = MobileScannerController(
    detectionSpeed: DetectionSpeed.noDuplicates,
    formats: const [BarcodeFormat.qrCode],
  );
  bool _handled = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _handleDetection(BarcodeCapture capture) async {
    if (_handled) return;
    for (final barcode in capture.barcodes) {
      final value = barcode.rawValue;
      if (value != null && value.startsWith(_airShareQrPrefix)) {
        _handled = true;
        await _controller.stop();
        if (mounted) Navigator.pop(context, value);
        return;
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.black,
      appBar: AppBar(
        backgroundColor: Colors.black,
        title: const Text('Scan File Share QR'),
      ),
      body: Stack(
        fit: StackFit.expand,
        children: [
          MobileScanner(
            controller: _controller,
            onDetect: _handleDetection,
          ),
          IgnorePointer(
            child: Container(
              decoration: ShapeDecoration(
                shape: _AirScannerOverlayShape(
                  borderColor: CyberPalette.accent,
                  borderRadius: 18,
                  borderLength: 34,
                  borderWidth: 4,
                  cutOutSize:
                      math.min(MediaQuery.of(context).size.width * 0.72, 300),
                ),
              ),
            ),
          ),
          Positioned(
            left: 24,
            right: 24,
            bottom: 42,
            child: Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: CyberPalette.surface.withOpacity(0.94),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: CyberPalette.outline),
              ),
              child: const Text(
                'Scan only the QR shown inside Cybersecurity Toolkit on the sender phone.',
                textAlign: TextAlign.center,
                style: TextStyle(
                  color: CyberPalette.textPrimary,
                  fontSize: 13,
                  height: 1.35,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _AirScannerOverlayShape extends ShapeBorder {
  final Color borderColor;
  final double borderWidth;
  final double borderLength;
  final double borderRadius;
  final double cutOutSize;

  const _AirScannerOverlayShape({
    required this.borderColor,
    required this.borderWidth,
    required this.borderLength,
    required this.borderRadius,
    required this.cutOutSize,
  });

  @override
  EdgeInsetsGeometry get dimensions => EdgeInsets.zero;

  @override
  Path getInnerPath(Rect rect, {TextDirection? textDirection}) => Path();

  @override
  Path getOuterPath(Rect rect, {TextDirection? textDirection}) =>
      Path()..addRect(rect);

  @override
  void paint(Canvas canvas, Rect rect, {TextDirection? textDirection}) {
    final center = rect.center;
    final cutOut = Rect.fromCenter(
      center: center,
      width: cutOutSize,
      height: cutOutSize,
    );
    final overlay = Path()
      ..fillType = PathFillType.evenOdd
      ..addRect(rect)
      ..addRRect(
          RRect.fromRectAndRadius(cutOut, Radius.circular(borderRadius)));
    canvas.drawPath(overlay, Paint()..color = Colors.black.withOpacity(0.58));

    final paint = Paint()
      ..color = borderColor
      ..style = PaintingStyle.stroke
      ..strokeWidth = borderWidth
      ..strokeCap = StrokeCap.round;
    final r = borderRadius;
    final l = borderLength;
    final path = Path()
      ..moveTo(cutOut.left, cutOut.top + l)
      ..lineTo(cutOut.left, cutOut.top + r)
      ..quadraticBezierTo(cutOut.left, cutOut.top, cutOut.left + r, cutOut.top)
      ..lineTo(cutOut.left + l, cutOut.top)
      ..moveTo(cutOut.right - l, cutOut.top)
      ..lineTo(cutOut.right - r, cutOut.top)
      ..quadraticBezierTo(
          cutOut.right, cutOut.top, cutOut.right, cutOut.top + r)
      ..lineTo(cutOut.right, cutOut.top + l)
      ..moveTo(cutOut.right, cutOut.bottom - l)
      ..lineTo(cutOut.right, cutOut.bottom - r)
      ..quadraticBezierTo(
          cutOut.right, cutOut.bottom, cutOut.right - r, cutOut.bottom)
      ..lineTo(cutOut.right - l, cutOut.bottom)
      ..moveTo(cutOut.left + l, cutOut.bottom)
      ..lineTo(cutOut.left + r, cutOut.bottom)
      ..quadraticBezierTo(
          cutOut.left, cutOut.bottom, cutOut.left, cutOut.bottom - r)
      ..lineTo(cutOut.left, cutOut.bottom - l);
    canvas.drawPath(path, paint);
  }

  @override
  ShapeBorder scale(double t) => this;
}
