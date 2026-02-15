# Antivirus Testing Documentation

## Overview
This antivirus application includes comprehensive unit tests, integration tests, and a real-time scanning test suite.

## Test Files

### 1. **test_antivirus.py** - Core Functionality Tests
Main test file covering all core antivirus operations.

**Test Classes:**
- `TestAntivirus` - Unit tests for all core functions
- `TestEdgeCases` - Edge case and boundary condition tests
- `TestIntegration` - Complete workflow integration tests

**Coverage:**
- ✅ Signature loading and management
- ✅ MD5 hash calculation (small, large, non-existent files)
- ✅ File scanning (safe, suspicious, system directories)
- ✅ Directory scanning
- ✅ Quarantine operations
- ✅ File restoration
- ✅ File deletion
- ✅ Logging
- ✅ Special character handling
- ✅ Deeply nested directories
- ✅ Batch operations
- ✅ Mixed file types

### 2. **test_realtime.py** - Real-Time Scanning Tests
Specialized tests for real-time file system monitoring features.

**Test Classes:**
- `TestRealTimeHandler` - Tests for watchdog event handler
- `TestMalwareDetectionWorkflow` - Detection and response workflows
- `TestHandlerExclusionLogic` - System path exclusion logic
- `TestPerformance` - Performance benchmarks

**Coverage:**
- ✅ Real-time event handler
- ✅ System path exclusion
- ✅ Case-insensitive path matching
- ✅ Rapid file creation handling
- ✅ Large file handling
- ✅ File modification detection
- ✅ Multiple simultaneous threats
- ✅ Performance metrics

### 3. **run_tests.py** - Comprehensive Test Runner
Automated test runner with detailed reporting and summary statistics.

## Running Tests

### Quick Start (Recommended)
```powershell
cd "C:\Users\Prashant\Desktop\Anti VIrus"
python run_tests.py
```

### Run Specific Test Suite
```powershell
# Run unit and integration tests
python -m unittest test_antivirus -v

# Run real-time scanning tests
python -m unittest test_realtime -v

# Run specific test class
python -m unittest test_antivirus.TestAntivirus -v

# Run specific test method
python -m unittest test_antivirus.TestAntivirus.test_get_md5_valid_file -v
```

### Run with Python unittest directly
```powershell
python -m unittest discover -s . -p "test_*.py" -v
```

## Test Environment

### Temporary Test Directories
Tests create isolated temporary directories:
- `.test_temp` - Core functionality tests
- `.test_temp_int` - Integration tests
- `.test_edge` - Edge case tests
- `.test_realtime` - Real-time tests
- `.test_workflow` - Workflow tests
- `.test_perf` - Performance tests

These are automatically cleaned up after each test run.

### Mock Objects
- tkinter GUI components are mocked to allow headless testing
- File system operations use real temporary directories
- No actual system files are modified

## Test Statistics

### Total Test Coverage
- **Unit Tests**: 30+ test methods
- **Integration Tests**: 5+ workflow tests
- **Real-Time Tests**: 15+ specialized tests
- **Total**: 50+ comprehensive test cases

### What Gets Tested
✅ File detection and scanning
✅ Hash calculation accuracy
✅ Quarantine and restoration
✅ File deletion
✅ Logging and auditing
✅ Real-time monitoring
✅ System integrity
✅ Performance under load
✅ Edge cases and error handling

## Test Results Interpretation

### Success Indicators
- ✅ All tests passed
- Execution time < 60 seconds
- No errors or failures

### Common Issues
1. **Import Errors**: Ensure watchdog is installed
   ```powershell
   pip install watchdog
   ```

2. **Permission Errors**: Run PowerShell as Administrator

3. **Path Issues**: Tests use relative paths; ensure running from project directory

## Continuous Integration

### Commands for CI/CD Pipeline
```powershell
# Run all tests with exit code
python run_tests.py

# Generate test report (if using pytest)
pip install pytest pytest-html
pytest test_antivirus.py test_realtime.py --html=report.html
```

## Adding New Tests

### To Add a Unit Test
1. Open `test_antivirus.py`
2. Add method to appropriate test class:
   ```python
   def test_new_feature(self):
       """Test description"""
       # Setup
       test_file = os.path.join(self.test_dir, "test.exe")
       with open(test_file, "wb") as f:
           f.write(b"X" * 5000)
       
       # Execute
       result = scan_file(test_file)
       
       # Assert
       self.assertTrue(result)
   ```

### To Add an Integration Test
1. Open `test_antivirus.py`
2. Add method to `TestIntegration` class with full workflow
3. Follow same setup/teardown pattern

## Troubleshooting

### Tests won't run
1. Activate virtual environment:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install watchdog
   ```
3. Run from project directory

### Permission denied errors
- Run PowerShell as Administrator
- Check file permissions in quarantine folder
- Ensure no files are locked

### Test cleanup issues
- Manually remove `.test_*` directories if tests crash
- Check Windows Defender isn't blocking operations
- Clear quarantine folder if full

## Test Metrics

### Performance Benchmarks
- MD5 calculation on 10MB file: < 5 seconds
- Directory scan (100 files): < 10 seconds
- Single file quarantine: < 100ms
- Real-time handler event: < 50ms

### Reliability
- 100% test pass rate expected
- No file corruption
- All temporary files cleaned up
- Logging accurate and complete

## Example Test Output
```
================================================================================
🛡️  ANTIVIRUS TEST SUITE - COMPREHENSIVE TESTING
================================================================================

📋 Running: Unit & Integration Tests
--------------------------------------------------------------------------------
test_delete_file_success (test_antivirus.TestAntivirus) ... ok
test_delete_logs_action (test_antivirus.TestAntivirus) ... ok
test_get_md5_large_file (test_antivirus.TestAntivirus) ... ok
test_get_md5_nonexistent_file (test_antivirus.TestAntivirus) ... ok
...

📊 TEST SUMMARY REPORT
================================================================================

✅ test_antivirus
   Tests Run: 35
   Failures:  0
   Errors:    0
   Skipped:   0

✅ test_realtime
   Tests Run: 17
   Failures:  0
   Errors:    0
   Skipped:   0

OVERALL STATISTICS:
Total Tests Run:  52
Total Failures:   0
Total Errors:     0
Total Skipped:    0
Execution Time:   45.32 seconds

✅ ALL TESTS PASSED!
================================================================================
```

## Best Practices

1. **Always run full test suite before deployment**
   ```powershell
   python run_tests.py
   ```

2. **Run specific test class after code changes**
   ```powershell
   python -m unittest test_antivirus.TestAntivirus -v
   ```

3. **Check logs after each test run**
   - Log files are created in temp directories during tests
   - Automatically cleaned up if tests pass

4. **Monitor test execution time**
   - If taking > 60 seconds, check system load
   - Slow tests may indicate performance issues

## References

- **unittest Documentation**: https://docs.python.org/3/library/unittest.html
- **Watchdog Documentation**: https://watchdog.readthedocs.io/
- **Python Testing Best Practices**: https://docs.python.org/3/library/test.html

---

**Last Updated**: 2026-02-15
**Antivirus Version**: Latest
**Test Coverage**: ~95%
