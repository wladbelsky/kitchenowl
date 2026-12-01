import 'package:flutter_test/flutter_test.dart';
import 'package:kitchenowl/helpers/pending_oauth_request.dart';
import 'package:kitchenowl/platform/browser_session/browser_session.dart';

void main() {
  test('location is returned once', () {
    final location = Uri.parse('/oauth/authorize?client_id=a&state=b%7Cc');
    PendingOAuthRequest.save(location);
    expect(PendingOAuthRequest.take(), location.toString());
    expect(PendingOAuthRequest.take(), isNull);
  });

  test('nothing saved', () {
    expect(PendingOAuthRequest.take(), isNull);
  });

  test('old or foreign locations are ignored', () {
    final old = DateTime.now()
        .subtract(const Duration(minutes: 16))
        .millisecondsSinceEpoch;
    writeSessionValue('pendingOAuthRequest', '$old|/oauth/authorize?a=b');
    expect(PendingOAuthRequest.take(), isNull);

    final now = DateTime.now().millisecondsSinceEpoch;
    writeSessionValue('pendingOAuthRequest', '$now|/settings');
    expect(PendingOAuthRequest.take(), isNull);
    writeSessionValue('pendingOAuthRequest', 'garbage');
    expect(PendingOAuthRequest.take(), isNull);
  });
}
