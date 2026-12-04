from app.product_names import device_family, marketing_name


def test_known_models():
    assert marketing_name("iPhone16,1") == "iPhone 15 Pro"
    assert marketing_name("iPad13,16") == "iPad Air (5.ª generación)"


def test_unknown_model_falls_back_to_family():
    assert marketing_name("iPhone99,9") == "iPhone (iPhone99,9)"
    assert marketing_name(None) is None


def test_family_detection():
    assert device_family("iPhone15,2") == "iPhone"
    assert device_family("iPad16,5") == "iPad"
    assert device_family("Watch6,1") == "unknown"
