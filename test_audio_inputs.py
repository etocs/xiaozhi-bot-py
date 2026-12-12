import unittest
from unittest.mock import Mock

from audio_inputs import input_devices, select_input


class AudioInputTests(unittest.TestCase):
    def test_multiple_hosts_and_output_only_devices(self):
        audio = Mock()
        audio.get_device_count.return_value = 3
        audio.get_device_info_by_index.side_effect = [
            {"maxInputChannels": 1, "hostApi": 0, "name": "internal"},
            {"maxInputChannels": 0, "hostApi": 1, "name": "speaker"},
            {"maxInputChannels": 2, "hostApi": 1, "name": "external"},
        ]
        self.assertEqual(input_devices(audio), [(0, "internal"), (2, "external")])

    def test_saved_index_survives_refresh_including_zero(self):
        available = [(0, "a"), (2, "b")]
        self.assertEqual(select_input(available, "2", 0), 2)
        self.assertEqual(select_input(available, 0, 2), 0)

    def test_unplugged_or_invalid_preference_uses_default_then_first(self):
        available = [(1, "a"), (5, "b")]
        self.assertEqual(select_input(available, 4, 5), 5)
        self.assertEqual(select_input(available, "bad", None), 1)

    def test_no_mic(self):
        self.assertIsNone(select_input([], None, None))


if __name__ == "__main__":
    unittest.main()
