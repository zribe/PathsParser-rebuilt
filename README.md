The original [PathsParser](https://github.com/spokwn/PathsParser) 1.2 leaves most of its detection rules out of the public code: the repo has 2, the exe has 27 and hides them with encryption. This is the reconstructed code with all 27 rules, feel free to build.

## It runs a second program

If you say yes to replacements, PathsParser writes a small program called `replaceparser.exe` to `%TEMP%\replaceparser`, runs it and deletes it when it's done. The original does the same, but only includes it as raw bytes. Here its code is in the `replaceparser` folder. It reads the NTFS journal to find files that were replaced.

## Reading the results

- A generic match isn't proof of cheating. Most of the generics look for packed files and common imports, so normal programs can match too. For example, `explorer.exe` matched 3 of them in my test.
- This build matches some of the rules itself, because they aren't encrypted here.
- `pe.signatures` doesn't work in your own `.yar` rules in this build. None of the built-in rules use it.

## Build

```powershell
python -m pip install ziglang==0.17.1
powershell -ExecutionPolicy Bypass -File build.ps1
```

The exe will be in the `build` folder.

## Third-party code

[YARA](https://github.com/VirusTotal/yara) 4.5.2 is in `third_party/yara` with its own license.
