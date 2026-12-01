import 'dart:js_interop';

@JS('sessionStorage.getItem')
external JSString? _getItem(JSString key);

@JS('sessionStorage.setItem')
external void _setItem(JSString key, JSString value);

@JS('sessionStorage.removeItem')
external void _removeItem(JSString key);

@JS('self')
external JSObject get _self;

@JS('top')
external JSObject? get _top;

/// Values that live as long as the browser tab, also across page reloads.
/// Outside the web they live as long as the app is running.
String? readSessionValue(String key) {
  try {
    return _getItem(key.toJS)?.toDart;
  } catch (_) {
    return null;
  }
}

void writeSessionValue(String key, String? value) {
  try {
    if (value == null) {
      _removeItem(key.toJS);
    } else {
      _setItem(key.toJS, value.toJS);
    }
  } catch (_) {
    // Storage can be disabled
  }
}

/// Whether the app is embedded into another website
bool isFramed() {
  try {
    return _top == null || !_self.strictEquals(_top).toDart;
  } catch (_) {
    return true;
  }
}
