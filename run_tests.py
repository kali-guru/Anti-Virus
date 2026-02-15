"""
Comprehensive Test Runner for Antivirus Application
Runs all unit tests and integration tests with detailed reporting
"""

import unittest
import sys
import os
from io import StringIO
import time

# Fix Unicode encoding on Windows
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

class TestRunner:
    """Main test runner with reporting"""
    
    def __init__(self):
        self.results = {}
        self.start_time = None
        self.end_time = None
    
    def run_all_tests(self):
        """Run all test suites"""
        print("\n" + "="*80)
        print("🛡️  ANTIVIRUS TEST SUITE - COMPREHENSIVE TESTING")
        print("="*80 + "\n")
        
        self.start_time = time.time()
        
        # Test files to run
        test_modules = [
            ("test_antivirus", "Unit & Integration Tests"),
            ("test_realtime", "Real-Time Scanning Tests"),
        ]
        
        for module_name, description in test_modules:
            self.run_test_module(module_name, description)
        
        self.end_time = time.time()
        self.print_summary()
    
    def run_test_module(self, module_name, description):
        """Run a specific test module"""
        print(f"\n📋 Running: {description}")
        print("-" * 80)
        
        try:
            # Load the test module
            loader = unittest.TestLoader()
            suite = loader.loadTestsFromName(module_name)
            
            # Run with detailed output
            runner = unittest.TextTestRunner(verbosity=2)
            result = runner.run(suite)
            
            # Store results
            self.results[module_name] = {
                'tests_run': result.testsRun,
                'failures': len(result.failures),
                'errors': len(result.errors),
                'skipped': len(result.skipped),
                'success': result.wasSuccessful()
            }
        
        except Exception as e:
            print(f"❌ Error loading {module_name}: {e}")
            self.results[module_name] = {'error': str(e)}
    
    def print_summary(self):
        """Print comprehensive test summary"""
        print("\n" + "="*80)
        print("📊 TEST SUMMARY REPORT")
        print("="*80)
        
        total_tests = 0
        total_failures = 0
        total_errors = 0
        total_skipped = 0
        
        for module_name, result in self.results.items():
            if 'error' in result:
                print(f"\n❌ {module_name}: FAILED TO LOAD")
                print(f"   Error: {result['error']}")
            else:
                total_tests += result['tests_run']
                total_failures += result['failures']
                total_errors += result['errors']
                total_skipped += result['skipped']
                
                status = "✅ PASS" if result['success'] else "❌ FAIL"
                print(f"\n{status} {module_name}")
                print(f"   Tests Run: {result['tests_run']}")
                print(f"   Failures:  {result['failures']}")
                print(f"   Errors:    {result['errors']}")
                print(f"   Skipped:   {result['skipped']}")
        
        # Overall summary
        print("\n" + "-"*80)
        print("OVERALL STATISTICS:")
        print("-"*80)
        print(f"Total Tests Run:  {total_tests}")
        print(f"Total Failures:   {total_failures}")
        print(f"Total Errors:     {total_errors}")
        print(f"Total Skipped:    {total_skipped}")
        
        elapsed = self.end_time - self.start_time
        print(f"Execution Time:   {elapsed:.2f} seconds")
        
        # Overall status
        if total_failures == 0 and total_errors == 0:
            print("\n✅ ALL TESTS PASSED!")
            return_code = 0
        else:
            print(f"\n❌ TESTS FAILED: {total_failures + total_errors} issue(s) found")
            return_code = 1
        
        print("="*80 + "\n")
        return return_code


def print_test_categories():
    """Print information about test categories"""
    categories = {
        "Unit Tests (test_antivirus.py)": [
            "✓ Signature Loading",
            "✓ MD5 Hash Calculation",
            "✓ File Scanning",
            "✓ Directory Scanning",
            "✓ Quarantine Operations",
            "✓ File Restoration",
            "✓ File Deletion",
            "✓ Edge Cases",
        ],
        "Integration Tests (test_antivirus.py)": [
            "✓ Scan → Quarantine → Restore",
            "✓ Scan → Delete",
            "✓ Batch Threat Handling",
            "✓ Mixed Safe/Malicious Files",
            "✓ Log Consistency",
        ],
        "Real-Time Scanner Tests (test_realtime.py)": [
            "✓ File System Event Handler",
            "✓ System Path Exclusion",
            "✓ Malware Detection Workflow",
            "✓ Rapid File Creation",
            "✓ Large File Handling",
            "✓ File Modification Detection",
            "✓ Multiple Simultaneous Threats",
            "✓ Performance Tests",
        ]
    }
    
    print("\n📚 TEST COVERAGE BY CATEGORY:")
    print("="*80)
    for category, tests in categories.items():
        print(f"\n{category}")
        for test in tests:
            print(f"  {test}")
    print("\n" + "="*80)


if __name__ == '__main__':
    print_test_categories()
    
    runner = TestRunner()
    exit_code = runner.run_all_tests()
    
    sys.exit(exit_code)
