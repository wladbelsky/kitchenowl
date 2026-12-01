import 'package:kitchenowl/platform/browser_session/browser_session.dart';

/// Remembers the OAuth request the user came for while they sign in.
///
/// Signing in with OIDC leaves the app and reloads it afterwards, so the
/// location has to survive that.
abstract final class PendingOAuthRequest {
  static const path = '/oauth/authorize';
  static const _key = 'pendingOAuthRequest';
  static const _maxAge = Duration(minutes: 15);

  static void save(Uri location) {
    writeSessionValue(
      _key,
      '${DateTime.now().millisecondsSinceEpoch}|$location',
    );
  }

  /// Returns the saved location once
  static String? take() {
    final value = readSessionValue(_key);
    if (value == null) return null;
    writeSessionValue(_key, null);
    final separator = value.indexOf('|');
    final savedAt =
        int.tryParse(value.substring(0, separator < 0 ? 0 : separator));
    if (savedAt == null) return null;
    final age = DateTime.now().millisecondsSinceEpoch - savedAt;
    if (age < 0 || age > _maxAge.inMilliseconds) return null;
    final location = value.substring(separator + 1);

    return Uri.tryParse(location)?.path == path ? location : null;
  }
}
