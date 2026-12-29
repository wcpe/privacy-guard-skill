import { spawnSync } from 'node:child_process';

export const PYTHON = ['python3', 'python', 'py'].find(cmd =>
  spawnSync(cmd, ['-c', 'import sys; sys.exit(sys.version_info < (3, 7))'], { stdio: 'ignore' }).status === 0);
if (!PYTHON) throw new Error('Python 3.7+ required for scanner tests');
