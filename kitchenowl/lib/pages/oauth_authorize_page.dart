import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:kitchenowl/cubits/auth_cubit.dart';
import 'package:kitchenowl/kitchenowl.dart';
import 'package:kitchenowl/platform/browser_session/browser_session.dart';
import 'package:kitchenowl/services/api/api_service.dart';
import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

/// Asks the signed in user whether an OAuth client (e.g. an MCP client) may
/// access their account. The backend sends the browser here.
class OAuthAuthorizePage extends StatefulWidget {
  final Map<String, String> params;

  const OAuthAuthorizePage({super.key, required this.params});

  @override
  State<OAuthAuthorizePage> createState() => _OAuthAuthorizePageState();
}

class _OAuthAuthorizePageState extends State<OAuthAuthorizePage> {
  late final Future<(String, String)?> _details;

  @override
  void initState() {
    super.initState();
    // Another website must not be able to trick the user into tapping allow
    _details = isFramed()
        ? Future.value(null)
        : ApiService.getInstance().getOAuthRequestDetails(widget.params);
  }

  Future<void> _decide(bool approve) async {
    final redirectUri = await ApiService.getInstance()
        .decideOAuthRequest(widget.params, approve);
    if (redirectUri == null) {
      if (!mounted) return;
      showSnackbar(
        context: context,
        content: Text(AppLocalizations.of(context)!.error),
        width: null,
      );

      return;
    }
    await launchUrl(Uri.parse(redirectUri), webOnlyWindowName: '_self');
  }

  @override
  Widget build(BuildContext context) {
    final authState = BlocProvider.of<AuthCubit>(context).state;
    final user = authState is Authenticated ? authState.user : null;

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 400),
              child: FutureBuilder(
                future: _details,
                builder: (context, snapshot) {
                  if (snapshot.connectionState != ConnectionState.done) {
                    return const Center(child: CircularProgressIndicator());
                  }
                  final details = snapshot.data;
                  if (details == null) {
                    return Text(
                      AppLocalizations.of(context)!.oauthConnectInvalid,
                      textAlign: TextAlign.center,
                    );
                  }
                  final (clientName, redirectHost) = details;

                  return Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(
                        AppLocalizations.of(context)!.oauthConnectTitle,
                        style: Theme.of(context).textTheme.headlineSmall,
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 16),
                      Text(
                        AppLocalizations.of(context)!
                            .oauthConnectMessage(clientName),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 8),
                      Text(
                        AppLocalizations.of(context)!
                            .oauthConnectRedirect(redirectHost),
                        textAlign: TextAlign.center,
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                      if (user != null)
                        Padding(
                          padding: const EdgeInsets.only(top: 16),
                          child: Center(
                            child: Chip(
                              avatar: const Icon(Icons.person_rounded),
                              label: Text(user.name),
                            ),
                          ),
                        ),
                      const SizedBox(height: 24),
                      LoadingFilledButton(
                        onPressed: () => _decide(true),
                        child: Text(AppLocalizations.of(context)!.oauthAllow),
                      ),
                      const SizedBox(height: 8),
                      TextButton(
                        onPressed: () => _decide(false),
                        child: Text(AppLocalizations.of(context)!.cancel),
                      ),
                    ],
                  );
                },
              ),
            ),
          ),
        ),
      ),
    );
  }
}
