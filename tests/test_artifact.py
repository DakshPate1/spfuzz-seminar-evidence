import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('artifact', str(Path(__file__).resolve().parents[1] / 'scripts/setup/inspect_artifact.py'))
artifact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifact)


class ArtifactTests(unittest.TestCase):
    def test_split_zip_reads_across_boundaries_and_seeks(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('fixture.txt', b'example payload' * 20)
        data = stream.getvalue()
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, offset in enumerate(range(0, len(data), 7)):
                path = Path(directory) / str(index)
                path.write_bytes(data[offset:offset+7])
                paths.append(path)
            with artifact.SplitReader(paths) as reader:
                self.assertEqual(reader.read(9), data[:9])
                reader.seek(-8, 2)
                self.assertEqual(reader.read(), data[-8:])
                reader.seek(0)
                with zipfile.ZipFile(reader) as archive:
                    self.assertEqual(archive.read('fixture.txt'), b'example payload' * 20)
                with self.assertRaises(ValueError):
                    reader.seek(-1)

    def test_missing_parts_refused_without_creating_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            with self.assertRaises(ValueError):
                artifact.inspect(Path(directory), output, True)
            self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
