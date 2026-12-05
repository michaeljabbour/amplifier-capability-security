"""Publication must be atomic and must not replace another writer's pathname."""
import errno
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import capability


class ExportPublicationTests(unittest.TestCase):
    def test_unsupported_atomic_publication_refuses_without_partial_file(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'skill.zip'
            with mock.patch.object(capability.os, 'link', side_effect=OSError(errno.ENOTSUP, 'unsupported')), \
                 mock.patch.object(capability.os, 'replace', side_effect=OSError('rename failed')) as replace:
                with self.assertRaisesRegex(ValueError, 'atomic'):
                    capability.export(capability.config(), output)
                replace.assert_not_called()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_unrelated_io_error_does_not_try_a_replacement(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'skill.zip'
            with mock.patch.object(capability.os, 'link', side_effect=OSError(errno.EIO, 'I/O error')), \
                 mock.patch.object(capability.os, 'replace') as replace:
                with self.assertRaises(OSError):
                    capability.export(capability.config(), output)
                replace.assert_not_called()
            self.assertFalse(output.exists())
