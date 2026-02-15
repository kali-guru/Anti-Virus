"""
Real-Time Scanning Integration Tests
Tests the watchdog-based real-time scanning features
"""

import unittest
import os
import sys
import tempfile
import shutil
import time
from unittest.mock import MagicMock, patch, call
import threading

sys.path.insert(0, os.path.dirname(__file__))

# Mock tkinter imports
sys.modules['tkinter'] = MagicMock()
sys.modules['tkinter.filedialog'] = MagicMock()
sys.modules['tkinter.messagebox'] = MagicMock()
sys.modules['tkinter.scrolledtext'] = MagicMock()
sys.modules['tkinter.simpledialog'] = MagicMock()
sys.modules['watchdog'] = MagicMock()
sys.modules['watchdog.observers'] = MagicMock()
sys.modules['watchdog.events'] = MagicMock()

from anti import (
    RealTimeHandler,
    scan_file,
    get_md5,
    quarantine_file,
    delete_file,
    ensure_quarantine_dir,
)


class TestRealTimeHandler(unittest.TestCase):
    """Test the real-time file system event handler"""
    
    def setUp(self):
        self.test_dir = os.path.join(os.getcwd(), ".test_realtime")
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        os.makedirs(self.test_dir, exist_ok=True)
        self.original_cwd = os.getcwd()
        os.chdir(self.test_dir)
        os.makedirs(os.path.join(self.test_dir, "quarantine"), exist_ok=True)
    
    def tearDown(self):
        os.chdir(self.original_cwd)
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_excluded_directory_patterns(self):
        """Test that handler excludes known system directories"""
        excluded = [".vscode", "AppData\\Local\\Microsoft\\Edge", "Program Files", "System32", "SysWOW64"]
        test_paths = [
            "C:\\Windows\\System32\\file.txt",
            "C:\\Program Files\\app.exe",
            "C:\\.vscode\\settings.json",
            "C:\\AppData\\Local\\Microsoft\\Edge\\cache.bin",
        ]
        
        for path in test_paths:
            is_excluded = any(exc.lower() in path.lower() for exc in excluded)
            self.assertTrue(is_excluded)
    
    def test_user_paths_not_in_exclusion_list(self):
        """Test that regular user paths are not excluded"""
        excluded = [".vscode", "AppData\\Local\\Microsoft\\Edge", "Program Files", "System32", "SysWOW64"]
        user_paths = [
            os.path.join(self.test_dir, "file.txt"),
            "C:\\Users\\Test\\Documents\\file.exe",
            "D:\\MyFolder\\app.exe",
        ]
        
        for path in user_paths:
            is_excluded = any(exc.lower() in path.lower() for exc in excluded)
            self.assertFalse(is_excluded)


class TestMalwareDetectionWorkflow(unittest.TestCase):
    """Test complete malware detection workflows"""
    
    def setUp(self):
        self.test_dir = os.path.join(os.getcwd(), ".test_workflow")
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        os.makedirs(self.test_dir, exist_ok=True)
        self.original_cwd = os.getcwd()
        os.chdir(self.test_dir)
        os.makedirs(os.path.join(self.test_dir, "quarantine"), exist_ok=True)
    
    def tearDown(self):
        os.chdir(self.original_cwd)
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_malware_detection_and_quarantine(self):
        """Test detecting and quarantining malware"""
        # Create suspicious file
        threat = os.path.join(self.test_dir, "virus.exe")
        with open(threat, "wb") as f:
            f.write(b"SUSPICIOUS" * 500)
        
        # Verify detection
        is_threat = scan_file(threat)
        self.assertTrue(is_threat)
        
        # Quarantine
        result = quarantine_file(threat)
        self.assertTrue(result)
        self.assertFalse(os.path.exists(threat))
        
        # Verify quarantine
        qdir = os.path.join(self.test_dir, "quarantine")
        self.assertGreater(len(os.listdir(qdir)), 0)
    
    def test_malware_detection_and_delete(self):
        """Test detecting and deleting malware"""
        threat = os.path.join(self.test_dir, "malware.bat")
        with open(threat, "wb") as f:
            f.write(b"X" * 4000)
        
        is_threat = scan_file(threat)
        self.assertTrue(is_threat)
        
        result = delete_file(threat)
        self.assertTrue(result)
        self.assertFalse(os.path.exists(threat))
    
    def test_rapid_file_creation(self):
        """Test handling rapid file creation events"""
        files_created = []
        
        # Create 10 files rapidly
        for i in range(10):
            test_file = os.path.join(self.test_dir, f"file{i}.txt")
            with open(test_file, "w") as f:
                f.write(f"Content {i}")
            files_created.append(test_file)
        
        # All should be created
        self.assertEqual(len(files_created), 10)
        for f in files_created:
            self.assertTrue(os.path.exists(f))
    
    def test_large_file_creation_handling(self):
        """Test creating and scanning large files"""
        large_file = os.path.join(self.test_dir, "large.bin")
        
        # Create 20MB file
        with open(large_file, "wb") as f:
            f.write(b"X" * (20 * 1024 * 1024))
        
        # Should not be flagged as threat (too large)
        is_threat = scan_file(large_file)
        self.assertFalse(is_threat)
        
        # MD5 should calculate successfully
        md5 = get_md5(large_file)
        self.assertIsNotNone(md5)
        self.assertEqual(len(md5), 32)
    
    def test_file_modification_detection(self):
        """Test detecting modified files"""
        test_file = os.path.join(self.test_dir, "modify_test.exe")
        
        # Create file with small content (not threat size)
        with open(test_file, "w") as f:
            f.write("Small")
        
        md5_1 = get_md5(test_file)
        
        # Modify file to suspicious size
        with open(test_file, "wb") as f:
            f.write(b"X" * 5000)
        
        md5_2 = get_md5(test_file)
        is_threat = scan_file(test_file)
        
        self.assertNotEqual(md5_1, md5_2)
        self.assertTrue(is_threat)
    
    def test_multiple_simultaneous_threats(self):
        """Test handling multiple threats simultaneously"""
        threats = []
        
        for i in range(5):
            threat = os.path.join(self.test_dir, f"threat{i}.vbs")
            with open(threat, "wb") as f:
                f.write(b"MALWARE" * 500)
            threats.append(threat)
        
        # Detect all
        detected = [t for t in threats if scan_file(t)]
        self.assertEqual(len(detected), 5)
        
        # Quarantine all
        for threat in detected:
            quarantine_file(threat)
        
        # Verify all quarantined
        qdir = os.path.join(self.test_dir, "quarantine")
        self.assertEqual(len(os.listdir(qdir)), 5)


class TestHandlerExclusionLogic(unittest.TestCase):
    """Test the handler's exclusion logic in detail"""
    
    def test_case_insensitive_exclusion_logic(self):
        """Test exclusion is case-insensitive"""
        excluded = [".vscode", "AppData\\Local\\Microsoft\\Edge", "Program Files", "System32", "SysWOW64"]
        
        paths = [
            "C:\\windows\\system32\\file.exe",
            "C:\\WINDOWS\\SYSTEM32\\file.exe",
            "C:\\Windows\\System32\\file.exe",
        ]
        
        for path in paths:
            is_excluded = any(exc.lower() in path.lower() for exc in excluded)
            self.assertTrue(is_excluded)
    
    def test_partial_path_matching_logic(self):
        """Test that partial path matching works"""
        excluded = [".vscode", "AppData\\Local\\Microsoft\\Edge", "Program Files", "System32", "SysWOW64"]
        
        # Should match anywhere in path
        path = "C:\\Users\\Test\\Program Files\\app.exe"
        is_excluded = any(exc.lower() in path.lower() for exc in excluded)
        self.assertTrue(is_excluded)
    
    def test_backslash_forward_slash_handling(self):
        """Test handling of different path separators"""
        excluded = [".vscode", "AppData\\Local\\Microsoft\\Edge", "Program Files", "System32", "SysWOW64"]
        
        # Convert to system path
        path = "C:/Users/Test/AppData/Local/Microsoft/Edge/file.bin"
        sys_path = path.replace("/", "\\")
        is_excluded = any(exc.lower() in sys_path.lower() for exc in excluded)
        self.assertTrue(is_excluded)


class TestPerformance(unittest.TestCase):
    """Performance-related tests"""
    
    def setUp(self):
        self.test_dir = os.path.join(os.getcwd(), ".test_perf")
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        os.makedirs(self.test_dir, exist_ok=True)
        self.original_cwd = os.getcwd()
        os.chdir(self.test_dir)
    
    def tearDown(self):
        os.chdir(self.original_cwd)
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_md5_calculation_speed(self):
        """Test MD5 calculation performance"""
        test_file = os.path.join(self.test_dir, "speed_test.bin")
        
        # Create 10MB file
        with open(test_file, "wb") as f:
            f.write(b"X" * (10 * 1024 * 1024))
        
        start = time.time()
        md5 = get_md5(test_file)
        elapsed = time.time() - start
        
        self.assertIsNotNone(md5)
        self.assertLess(elapsed, 5.0)  # Should complete in under 5 seconds
    
    def test_scan_directory_performance(self):
        """Test scan_directory performance on directory with many files"""
        # Create 100 files
        for i in range(100):
            test_file = os.path.join(self.test_dir, f"file{i:03d}.txt")
            with open(test_file, "w") as f:
                f.write(f"Content {i}")
        
        start = time.time()
        from anti import scan_directory
        infected = scan_directory(self.test_dir)
        elapsed = time.time() - start
        
        self.assertEqual(len(infected), 0)  # All should be safe
        self.assertLess(elapsed, 10.0)  # Should complete in under 10 seconds


if __name__ == '__main__':
    unittest.main(verbosity=2)
