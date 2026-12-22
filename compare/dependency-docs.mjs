import { execFileSync } from 'node:child_process';
import { pythonCommand } from './runners.mjs';

execFileSync(pythonCommand, ['-B', 'compare/dependencies.py', process.argv[2]], { stdio: 'inherit' });
