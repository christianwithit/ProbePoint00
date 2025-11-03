#!/usr/bin/env python3
"""Fix service_detection.py file"""

with open('service_detection_backup.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Add logging import if not present
if 'import logging' not in content:
    content = content.replace(
        'from typing import Optional',
        'from typing import Optional\nimport logging\n\nlogger = logging.getLogger(__name__)'
    )

with open('probepoint/utils/service_detection.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('File restored with logging')
