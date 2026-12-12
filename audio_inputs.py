"""Global PyAudio device indices as expected by PyAudio.open()."""


def input_devices(audio):
    devices = []
    for index in range(audio.get_device_count()):
        info = audio.get_device_info_by_index(index)
        if info.get("maxInputChannels", 0) > 0:
            devices.append((index, info.get("name", "")))
    return devices


def select_input(devices, saved, default):
    available = {index for index, _ in devices}
    try:
        saved = int(saved)
    except (TypeError, ValueError):
        saved = None
    if saved in available:
        return saved
    if default in available:
        return default
    return devices[0][0] if devices else None
