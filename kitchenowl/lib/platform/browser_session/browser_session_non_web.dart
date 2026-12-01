final Map<String, String> _values = {};

/// Values that live as long as the browser tab, also across page reloads.
/// Outside the web they live as long as the app is running.
String? readSessionValue(String key) => _values[key];

void writeSessionValue(String key, String? value) {
  if (value == null) {
    _values.remove(key);
  } else {
    _values[key] = value;
  }
}

/// Whether the app is embedded into another website
bool isFramed() => false;
