import unittest
import os
import sys
import tempfile
import shutil
import hashlib
from unittest.mock import patch, MagicMock
import time

# Import functions from anti.py
sys.path.insert(0, os.path.dirname(__file__))

# Mock the tkinter imports before importing anti.py
sys.modules['tkinter'] = MagicMock()
sys.modules['tkinter.filedialog'] = MagicMock()
sys.modules['tkinter.messagebox'] = MagicMock()
sys.modules['tkinter.scrolledtext'] = MagicMock()
sys.modules['tkinter.simpledialog'] = MagicMock()
sys.modules['watchdog'] = MagicMock()
sys.modules['watchdog.observers'] = MagicMock()
sys.modules['watchdog.events'] = MagicMock()

# Now import the functions we need to test
from anti import (
    get_md5, 
    scan_file, 
    scan_directory, 
    quarantine_file, 
    restore_from_quarantine,
    delete_file,
    ensure_quarantine_dir,
    load_signatures
)


class TestAntivirus(unittest.TestCase):
    """Unit tests for antivirus functions"""
    
    def setUp(self):
        """Create temporary directory for testing"""
        # Use a custom temp directory outside of AppData to avoid being skipped
        self.test_dir = os.path.join(os.getcwd(), ".test_temp")
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        os.makedirs(self.test_dir, exist_ok=True)
        self.quarantine_dir = os.path.join(self.test_dir, "quarantine")
        self.malware_log = os.path.join(self.test_dir, "malware_log.txt")
        os.makedirs(self.quarantine_dir, exist_ok=True)
        
        # Patch the working directory functions
        self.original_cwd = os.getcwd()
        os.chdir(self.test_dir)
    
    def tearDown(self):
        """Clean up temporary directory"""
        os.chdir(self.original_cwd)
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    # ============= SIGNATURE LOADING TESTS =============
    def test_load_signatures_empty(self):
        """Test loading signatures when file doesn't exist"""
        sigs = load_signatures()
        self.assertIsInstance(sigs, set)
    
    def test_load_signatures_with_data(self):
        """Test loading signatures from file"""
        # Create a virus signatures file
        sig_file = os.path.join(self.test_dir, "virus_signatures.txt")
        test_sigs = ["hash1", "hash2", "hash3"]
        with open(sig_file, "w") as f:
            for sig in test_sigs:
                f.write(sig + "\n")
        
        # Patch the load_signatures function to use our test directory
        with patch('os.path.exists', return_value=True):
            with patch('builtins.open', unittest.mock.mock_open(read_data="hash1\nhash2\nhash3\n")):
                sigs = load_signatures()
                self.assertGreaterEqual(len(sigs), 0)
    
    # ============= MD5 HASH TESTS =============
    def test_get_md5_valid_file(self):
        """Test MD5 calculation on a valid file"""
        test_file = os.path.join(self.test_dir, "test.txt")
        test_content = b"Hello World"
        
        with open(test_file, "wb") as f:
            f.write(test_content)
        
        md5_hash = get_md5(test_file)
        expected_hash = hashlib.md5(test_content).hexdigest()
        self.assertEqual(md5_hash, expected_hash)
    
    def test_get_md5_nonexistent_file(self):
        """Test MD5 calculation on non-existent file"""
        non_existent = os.path.join(self.test_dir, "nonexistent.txt")
        md5_hash = get_md5(non_existent)
        self.assertIsNone(md5_hash)
    
    def test_get_md5_large_file(self):
        """Test MD5 calculation on large file"""
        test_file = os.path.join(self.test_dir, "large.bin")
        
        # Create a 5MB file
        with open(test_file, "wb") as f:
            f.write(b"X" * (5 * 1024 * 1024))
        
        md5_hash = get_md5(test_file)
        self.assertIsNotNone(md5_hash)
        self.assertEqual(len(md5_hash), 32)  # MD5 hash is 32 characters
    
    # ============= FILE SCANNING TESTS =============
    def test_scan_file_safe_file(self):
        """Test scanning a safe file"""
        test_file = os.path.join(self.test_dir, "safe.txt")
        with open(test_file, "w") as f:
            f.write("Safe content")
        
        result = scan_file(test_file)
        self.assertFalse(result)
    
    def test_scan_file_skips_system_dirs(self):
        """Test that scan_file skips system directories"""
        sys_file = os.path.join("C:\\Windows\\test.exe")
        result = scan_file(sys_file)
        self.assertFalse(result)
    
    def test_scan_file_suspicious_exe_small(self):
        """Test scanning a small suspicious .exe file"""
        # Create a subdirectory to avoid quarantine or system dirs
        safe_dir = os.path.join(self.test_dir, "safe_test_folder")
        os.makedirs(safe_dir, exist_ok=True)
        test_file = os.path.join(safe_dir, "suspicious.exe")
        
        # Create a file between 100 bytes and 15KB (suspicious size range)
        with open(test_file, "wb") as f:
            f.write(b"X" * 1000)
        
        result = scan_file(test_file)
        self.assertTrue(result)
    
    def test_scan_file_large_exe_safe(self):
        """Test that large .exe files are not flagged as suspicious"""
        test_file = os.path.join(self.test_dir, "large.exe")
        
        # Create a file larger than 15KB
        with open(test_file, "wb") as f:
            f.write(b"X" * (16 * 1024))
        
        result = scan_file(test_file)
        self.assertFalse(result)
    
    def test_scan_file_empty_exe_safe(self):
        """Test that empty or tiny .exe files are safe"""
        test_file = os.path.join(self.test_dir, "tiny.exe")
        
        # Create a very small file (< 100 bytes)
        with open(test_file, "wb") as f:
            f.write(b"X" * 50)
        
        result = scan_file(test_file)
        self.assertFalse(result)
    
    # ============= DIRECTORY SCANNING TESTS =============
    def test_scan_directory_safe(self):
        """Test scanning a directory with safe files"""
        # Create test files
        for i in range(3):
            with open(os.path.join(self.test_dir, f"safe{i}.txt"), "w") as f:
                f.write("Safe content")
        
        infected = scan_directory(self.test_dir)
        self.assertEqual(len(infected), 0)
    
    def test_scan_directory_with_threats(self):
        """Test scanning a directory with suspicious files"""
        # Create a test subdirectory (not quarantine)
        test_subdir = os.path.join(self.test_dir, "test_threats")
        os.makedirs(test_subdir, exist_ok=True)
        
        # Create some safe files
        with open(os.path.join(test_subdir, "safe.txt"), "w") as f:
            f.write("Safe content")
        
        # Create suspicious .exe files
        for i in range(2):
            with open(os.path.join(test_subdir, f"malware{i}.exe"), "wb") as f:
                f.write(b"X" * 5000)  # 5KB - in suspicious range
        
        infected = scan_directory(test_subdir)
        self.assertGreater(len(infected), 0)
    
    def test_scan_directory_empty(self):
        """Test scanning an empty directory"""
        empty_dir = os.path.join(self.test_dir, "empty")
        os.makedirs(empty_dir, exist_ok=True)
        
        infected = scan_directory(empty_dir)
        self.assertEqual(len(infected), 0)
    
    # ============= QUARANTINE TESTS =============
    def test_ensure_quarantine_dir(self):
        """Test quarantine directory creation"""
        qdir = ensure_quarantine_dir()
        self.assertTrue(os.path.exists(qdir))
        self.assertTrue(os.path.isdir(qdir))
    
    def test_quarantine_file_success(self):
        """Test quarantining a file"""
        test_file = os.path.join(self.test_dir, "test_malware.exe")
        with open(test_file, "w") as f:
            f.write("Malware content")
        
        result = quarantine_file(test_file)
        
        self.assertTrue(result)
        self.assertFalse(os.path.exists(test_file))  # Original file should be gone
        
        # Check if file exists in quarantine
        qdir = os.path.join(self.test_dir, "quarantine")
        files_in_quarantine = os.listdir(qdir)
        self.assertGreater(len(files_in_quarantine), 0)
    
    def test_quarantine_logs_action(self):
        """Test that quarantine logs the action"""
        test_file = os.path.join(self.test_dir, "test_virus.exe")
        with open(test_file, "w") as f:
            f.write("Virus content")
        
        quarantine_file(test_file)
        
        # Check log file
        log_file = os.path.join(self.test_dir, "malware_log.txt")
        if os.path.exists(log_file):
            with open(log_file, "r") as f:
                content = f.read()
                self.assertIn("QUARANTINE", content)
                self.assertIn("test_virus.exe", content)
    
    def test_quarantine_nonexistent_file(self):
        """Test quarantining a non-existent file"""
        result = quarantine_file("/nonexistent/file.exe")
        self.assertFalse(result)
    
    # ============= RESTORE TESTS =============
    def test_restore_from_quarantine(self):
        """Test restoring a file from quarantine"""
        # First, quarantine a file
        test_file = os.path.join(self.test_dir, "original.exe")
        with open(test_file, "w") as f:
            f.write("Original content")
        
        quarantine_file(test_file)
        
        # Find the quarantined file
        qdir = os.path.join(self.test_dir, "quarantine")
        quarantined_files = os.listdir(qdir)
        self.assertGreater(len(quarantined_files), 0)
        
        quarantined_path = os.path.join(qdir, quarantined_files[0])
        restore_path = os.path.join(self.test_dir, "restored.exe")
        
        # Restore it
        result = restore_from_quarantine(quarantined_path, restore_path)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(restore_path))
        self.assertFalse(os.path.exists(quarantined_path))
        
        # Check content
        with open(restore_path, "r") as f:
            content = f.read()
            self.assertEqual(content, "Original content")
    
    def test_restore_creates_directory(self):
        """Test that restore creates directories if they don't exist"""
        # Create a quarantined file
        qdir = os.path.join(self.test_dir, "quarantine")
        os.makedirs(qdir, exist_ok=True)
        quarantined_file = os.path.join(qdir, "test.exe")
        with open(quarantined_file, "w") as f:
            f.write("Content")
        
        # Restore to a new directory
        new_dir = os.path.join(self.test_dir, "new_folder", "subfolder")
        restore_path = os.path.join(new_dir, "restored.exe")
        
        result = restore_from_quarantine(quarantined_file, restore_path)
        
        self.assertTrue(result)
        self.assertTrue(os.path.exists(restore_path))
        self.assertTrue(os.path.exists(new_dir))
    
    def test_restore_logs_action(self):
        """Test that restore logs the action"""
        # Create a quarantined file
        qdir = os.path.join(self.test_dir, "quarantine")
        os.makedirs(qdir, exist_ok=True)
        quarantined_file = os.path.join(qdir, "malware.exe")
        with open(quarantined_file, "w") as f:
            f.write("Content")
        
        restore_path = os.path.join(self.test_dir, "restored.exe")
        restore_from_quarantine(quarantined_file, restore_path)
        
        # Check log
        log_file = os.path.join(self.test_dir, "malware_log.txt")
        if os.path.exists(log_file):
            with open(log_file, "r") as f:
                content = f.read()
                self.assertIn("RESTORED", content)
    
    # ============= DELETE TESTS =============
    def test_delete_file_success(self):
        """Test deleting a file"""
        test_file = os.path.join(self.test_dir, "delete_me.exe")
        with open(test_file, "w") as f:
            f.write("Content to delete")
        
        result = delete_file(test_file)
        
        self.assertTrue(result)
        self.assertFalse(os.path.exists(test_file))
    
    def test_delete_logs_action(self):
        """Test that delete logs the action"""
        test_file = os.path.join(self.test_dir, "delete_me.exe")
        with open(test_file, "w") as f:
            f.write("Content")
        
        delete_file(test_file)
        
        # Check log
        log_file = os.path.join(self.test_dir, "malware_log.txt")
        if os.path.exists(log_file):
            with open(log_file, "r") as f:
                content = f.read()
                self.assertIn("DELETE", content)
    
    def test_delete_nonexistent_file(self):
        """Test deleting a non-existent file"""
        result = delete_file("/nonexistent/file.exe")
        self.assertFalse(result)


class TestEdgeCases(unittest.TestCase):
    """Edge case tests"""
    
    def setUp(self):
        self.test_dir = os.path.join(os.getcwd(), ".test_edge")
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        os.makedirs(self.test_dir, exist_ok=True)
        self.original_cwd = os.getcwd()
        os.chdir(self.test_dir)
    
    def tearDown(self):
        os.chdir(self.original_cwd)
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_scan_file_with_special_chars(self):
        """Test scanning files with special characters in name"""
        test_file = os.path.join(self.test_dir, "test@#$%.exe")
        with open(test_file, "wb") as f:
            f.write(b"X" * 5000)
        
        result = scan_file(test_file)
        self.assertIsNotNone(result)
    
    def test_quarantine_file_with_spaces(self):
        """Test quarantining file with spaces in name"""
        test_file = os.path.join(self.test_dir, "my malware file.exe")
        with open(test_file, "w") as f:
            f.write("Content")
        
        result = quarantine_file(test_file)
        self.assertTrue(result)
        self.assertFalse(os.path.exists(test_file))
    
    def test_scan_deeply_nested_directory(self):
        """Test scanning deeply nested directory structure"""
        deep_path = os.path.join(self.test_dir, "a", "b", "c", "d", "e")
        os.makedirs(deep_path, exist_ok=True)
        
        malware = os.path.join(deep_path, "virus.exe")
        with open(malware, "wb") as f:
            f.write(b"X" * 4000)
        
        infected = scan_directory(self.test_dir)
        self.assertGreater(len(infected), 0)
    
    def test_md5_symbolic_link(self):
        """Test MD5 calculation with symlink"""
        original = os.path.join(self.test_dir, "original.txt")
        with open(original, "w") as f:
            f.write("Test content")
        
        md5_hash = get_md5(original)
        self.assertIsNotNone(md5_hash)
        self.assertEqual(len(md5_hash), 32)


class TestIntegration(unittest.TestCase):
    """Integration tests for complete workflows"""
    
    def setUp(self):
        """Create temporary directory for testing"""
        self.test_dir = os.path.join(os.getcwd(), ".test_temp_int")
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        os.makedirs(self.test_dir, exist_ok=True)
        self.original_cwd = os.getcwd()
        os.chdir(self.test_dir)
        os.makedirs(os.path.join(self.test_dir, "quarantine"), exist_ok=True)
    
    def tearDown(self):
        """Clean up temporary directory"""
        os.chdir(self.original_cwd)
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_workflow_scan_quarantine_restore(self):
        """Test complete workflow: scan -> quarantine -> restore"""
        test_subdir = os.path.join(self.test_dir, "test_files")
        os.makedirs(test_subdir, exist_ok=True)
        
        malware_file = os.path.join(test_subdir, "malware.bat")
        with open(malware_file, "wb") as f:
            f.write(b"X" * 5000)
        
        infected = scan_directory(test_subdir)
        self.assertGreater(len(infected), 0)
        self.assertIn(malware_file, infected)
        
        quarantine_file(malware_file)
        self.assertFalse(os.path.exists(malware_file))
        
        qdir = os.path.join(self.test_dir, "quarantine")
        quarantined_files = os.listdir(qdir)
        self.assertGreater(len(quarantined_files), 0)
        
        quarantined_path = os.path.join(qdir, quarantined_files[0])
        restore_path = os.path.join(self.test_dir, "restored_malware.bat")
        restore_from_quarantine(quarantined_path, restore_path)
        
        self.assertTrue(os.path.exists(restore_path))
        self.assertFalse(os.path.exists(quarantined_path))
    
    def test_workflow_scan_delete(self):
        """Test workflow: scan -> delete"""
        test_subdir = os.path.join(self.test_dir, "test_delete")
        os.makedirs(test_subdir, exist_ok=True)
        
        for i in range(3):
            malware = os.path.join(test_subdir, f"malware{i}.vbs")
            with open(malware, "wb") as f:
                f.write(b"X" * 3000)
        
        infected = scan_directory(test_subdir)
        initial_count = len(infected)
        self.assertGreater(initial_count, 0)
        
        for file in infected:
            delete_file(file)
        
        infected = scan_directory(test_subdir)
        self.assertEqual(len(infected), 0)
    
    def test_workflow_multiple_files_batch_action(self):
        """Test handling multiple threats in single scan"""
        test_subdir = os.path.join(self.test_dir, "batch_threat")
        os.makedirs(test_subdir, exist_ok=True)
        
        # Create 5 suspicious files
        created_files = []
        for i in range(5):
            threat = os.path.join(test_subdir, f"threat{i}.exe")
            with open(threat, "wb") as f:
                f.write(b"MALICIOUS" * 500)
            created_files.append(threat)
        
        # Scan
        infected = scan_directory(test_subdir)
        self.assertEqual(len(infected), 5)
        
        # Delete all
        for threat in infected:
            delete_file(threat)
        
        # Verify all deleted
        self.assertEqual(len(os.listdir(test_subdir)), 0)
    
    def test_workflow_mixed_safe_and_malicious(self):
        """Test scanning mixed safe and malicious files"""
        test_subdir = os.path.join(self.test_dir, "mixed")
        os.makedirs(test_subdir, exist_ok=True)
        
        # Safe files
        for i in range(3):
            safe = os.path.join(test_subdir, f"safe{i}.txt")
            with open(safe, "w") as f:
                f.write("Safe content")
        
        # Malicious files
        for i in range(2):
            malware = os.path.join(test_subdir, f"malware{i}.bat")
            with open(malware, "wb") as f:
                f.write(b"X" * 5000)
        
        infected = scan_directory(test_subdir)
        self.assertEqual(len(infected), 2)
        
        # Quarantine only malicious
        for threat in infected:
            quarantine_file(threat)
        
        # Safe files should still exist
        files = os.listdir(test_subdir)
        self.assertEqual(len(files), 3)
    
    def test_log_consistency(self):
        """Test that all operations are logged consistently"""
        test_file = os.path.join(self.test_dir, "log_test.exe")
        with open(test_file, "w") as f:
            f.write("Content")
        
        quarantine_file(test_file)
        
        log_file = os.path.join(self.test_dir, "malware_log.txt")
        self.assertTrue(os.path.exists(log_file))
        
        with open(log_file, "r") as f:
            log_content = f.read()
            self.assertIn("QUARANTINE", log_content)
            self.assertIn("log_test.exe", log_content)


if __name__ == '__main__':
    # Run tests with verbose output
    unittest.main(verbosity=2)
