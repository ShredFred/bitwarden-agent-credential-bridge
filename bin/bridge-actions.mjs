#!/usr/bin/env node
import { runActionsCli } from '../src/action-cli.mjs';

process.exitCode = await runActionsCli();
