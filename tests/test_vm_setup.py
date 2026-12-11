import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('vm_setup', str(Path(__file__).resolve().parents[1] / 'scripts/setup/create_vm.py'))
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class VMSetupTests(unittest.TestCase):
    def test_plan_preserves_original_and_disables_network_and_sharing(self):
        commands = vm.plan()
        self.assertFalse(any(c[1] in ('startvm', 'controlvm') for c in commands))
        modify = next(c for c in commands if c[1] == 'modifyvm')
        for slot in range(1, 9):
            self.assertEqual(modify[modify.index('--nic' + str(slot)) + 1], 'none')
        self.assertEqual(modify[modify.index('--clipboard-mode') + 1], 'disabled')
        self.assertEqual(modify[modify.index('--drag-and-drop') + 1], 'disabled')
        attached = next(c for c in commands if c[1] == 'storageattach')
        self.assertIn(str(vm.WORKING), attached)
        self.assertNotIn(str(vm.ORIGINAL), attached)
        self.assertFalse(any(c[1] == 'sharedfolder' for c in commands))

    def test_verifier_rejects_unsafe_or_unknown_settings(self):
        values = {'memory': '4096', 'cpus': '2', 'VMState': 'poweroff',
                  'clipboard': 'disabled', 'draganddrop': 'disabled', 'vrde': 'off',
                  'usb': 'off', 'ehci': 'off', 'xhci': 'off'}
        values.update({'nic' + str(slot): 'none' for slot in range(1, 9)})
        text = '\n'.join(k + '="' + v + '"' for k, v in values.items())
        self.assertEqual(vm.verify(text)['VMState'], 'poweroff')
        for extra in ['\nnic1="nat"', '\nSharedFolderNameMachineMapping1="host"']:
            with self.assertRaises(ValueError):
                vm.verify(text + extra)
        with self.assertRaises(ValueError):
            vm.verify('memory="4096"')


if __name__ == '__main__':
    unittest.main()
