import 'dart:convert';

import 'package:kitchenowl/services/api/api_service.dart';

/// Connecting OAuth clients (e.g. MCP clients) to the account of the user
extension OAuthApi on ApiService {
  static const baseRoute = '/oauth/authorize';

  /// The name of the client and the host it sends the user back to.
  /// Null if the request is not valid.
  Future<(String, String)?> getOAuthRequestDetails(
    Map<String, String> params,
  ) async {
    final res = await get('$baseRoute/details', queryParameters: params);
    if (res.statusCode != 200) return null;
    final body = jsonDecode(res.body);

    return (body['client_name'] as String, body['redirect_host'] as String);
  }

  /// Allows or denies the request. Returns where to send the user next.
  Future<String?> decideOAuthRequest(
    Map<String, String> params,
    bool approve,
  ) async {
    final res = await post(
      baseRoute,
      jsonEncode({...params, 'approve': approve}),
    );
    if (res.statusCode != 200) return null;

    return jsonDecode(res.body)['redirect_uri'] as String?;
  }
}
