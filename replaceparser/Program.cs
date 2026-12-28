using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace Journal
{
	internal class Program
	{
		private static void Main(string[] args)
		{
			string outputFilePath = GetOutputFilePath(args);
			Stopwatch stopwatch = Stopwatch.StartNew();
			try
			{
				using (StreamWriter streamWriter = new StreamWriter(outputFilePath))
				{
					foreach (DriveInfo item in from d in DriveInfo.GetDrives()
						where d.DriveType == DriveType.Fixed
						select d)
					{
						streamWriter.WriteLine("Scanning drive: " + item.Name);
						ScanDrive(item, streamWriter);
						streamWriter.WriteLine(new string('-', 50));
						streamWriter.WriteLine();
					}
				}
				stopwatch.Stop();
				long elapsedMilliseconds = stopwatch.ElapsedMilliseconds;
				PrependExecutionTime(outputFilePath, elapsedMilliseconds);
				Console.WriteLine("Data has been written to " + outputFilePath);
				if (args.Length == 0)
				{
					Process.Start("notepad.exe", outputFilePath);
				}
			}
			catch (Exception ex)
			{
				Console.WriteLine("An error occurred: " + ex.Message);
			}
		}

		private static string GetOutputFilePath(string[] args)
		{
			if (args.Length != 0)
			{
				return args[0];
			}
			return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "usnjournal.txt");
		}

		private static void PrependExecutionTime(string outputFile, long elapsedMs)
		{
			List<string> list = File.ReadAllLines(outputFile).ToList();
			list.Insert(0, string.Format("Execution time: {0} ms", elapsedMs));
			list.Insert(1, string.Empty);
			File.WriteAllLines(outputFile, list);
		}

		private static void ScanDrive(DriveInfo drive, StreamWriter writer)
		{
			NtfsUsnJournal ntfsUsnJournal = new NtfsUsnJournal(drive);
			Win32Api.USN_JOURNAL_DATA usnJournalState = default(Win32Api.USN_JOURNAL_DATA);
			NtfsUsnJournal.UsnJournalReturnCode usnJournalState2 = ntfsUsnJournal.GetUsnJournalState(ref usnJournalState);
			if (usnJournalState2 != NtfsUsnJournal.UsnJournalReturnCode.USN_JOURNAL_SUCCESS)
			{
				writer.WriteLine(string.Format("Failed to get the state of the USN Journal for drive {0}. Return code: {1}", drive.Name, usnJournalState2));
				return;
			}
			WriteUsnJournalState(drive, writer, usnJournalState);
			List<Win32Api.UsnEntry> usnEntries;
			Win32Api.USN_JOURNAL_DATA newUsnState;
			if (ntfsUsnJournal.GetUsnJournalEntries(usnJournalState, uint.MaxValue, out usnEntries, out newUsnState) != NtfsUsnJournal.UsnJournalReturnCode.USN_JOURNAL_SUCCESS)
			{
				writer.WriteLine("Failed to retrieve USN Journal entries.");
				return;
			}
			List<Win32Api.UsnEntry> list = usnEntries.ToList();
			writer.WriteLine(string.Format("Total entries in the USN Journal: {0}", list.Count));
			writer.WriteLine();
			DetectExplorerReplacement(list, writer);
			DetectCopyReplacement(list, writer);
			DetectTypePattern(list, writer);
			DetectDeleteEntries(list, writer);
			if (list.Any())
			{
				DateTime dateTime = DateTime.FromFileTime(list.Min((Win32Api.UsnEntry e) => e.TimeStamp));
				DateTime dateTime2 = DateTime.FromFileTime(list.Max((Win32Api.UsnEntry e) => e.TimeStamp));
				writer.WriteLine(string.Format("Oldest entry timestamp: {0}", dateTime));
				writer.WriteLine(string.Format("Newest entry timestamp: {0}", dateTime2));
			}
			else
			{
				writer.WriteLine("No entries found in the USN Journal.");
			}
			writer.WriteLine();
		}

		private static void WriteUsnJournalState(DriveInfo drive, StreamWriter writer, Win32Api.USN_JOURNAL_DATA journalState)
		{
			writer.WriteLine("USN Journal State for drive " + drive.Name + ":");
			writer.WriteLine(string.Format("Journal ID: {0}", journalState.UsnJournalID));
			writer.WriteLine(string.Format("First USN: {0}", journalState.FirstUsn));
			writer.WriteLine(string.Format("Next USN: {0}", journalState.NextUsn));
			writer.WriteLine(string.Format("Lowest Valid USN: {0}", journalState.LowestValidUsn));
			writer.WriteLine(string.Format("Max USN: {0}", journalState.MaxUsn));
			writer.WriteLine(string.Format("Maximum Size: {0}", journalState.MaximumSize));
			writer.WriteLine(string.Format("Allocation Delta: {0}", journalState.AllocationDelta));
			writer.WriteLine();
		}

		private static void DetectTypePattern(List<Win32Api.UsnEntry> entries, StreamWriter writer)
		{
			string[][] pattern = new string[2][]
			{
				new string[2] { "Data extend", "Data truncation" },
				new string[3] { "Data extend", "Data truncation", "Close" }
			};
			string[][] pattern2 = new string[2][]
			{
				new string[1] { "Data truncation" },
				new string[2] { "Data extend", "Data truncation" }
			};
			bool flag = false;
			for (int i = 0; i < entries.Count - 1; i++)
			{
				if (AllSameName(entries, i, 2))
				{
					List<string> reasons = new List<string>
					{
						GetReasonText(entries[i].Reason),
						GetReasonText(entries[i + 1].Reason)
					};
					if (CheckPattern(reasons, pattern) || CheckPattern(reasons, pattern2))
					{
						flag = true;
						writer.WriteLine("Type pattern found in file: " + entries[i].Name);
						writer.WriteLine("{");
						WritePattern(entries, writer, i, 2, null);
						writer.WriteLine("}");
					}
				}
			}
			if (!flag)
			{
				writer.WriteLine("No patterns detected in the last 3 hours.");
			}
		}

		private static void DetectExplorerReplacement(List<Win32Api.UsnEntry> entries, StreamWriter writer)
		{
			string[][] pattern = new string[4][]
			{
				new string[2] { "File delete", "Close" },
				new string[1] { "Rename: old name" },
				new string[1] { "Rename: new name" },
				new string[2] { "Rename: new name", "Close" }
			};
			bool flag = false;
			for (int i = 0; i < entries.Count - 3; i++)
			{
				if (CheckPattern(new List<string>
				{
					GetReasonText(entries[i].Reason),
					GetReasonText(entries[i + 1].Reason),
					GetReasonText(entries[i + 2].Reason),
					GetReasonText(entries[i + 3].Reason)
				}, pattern) && AllSameName(entries, i, 4))
				{
					flag = true;
					writer.WriteLine("Explorer replacement found in file: " + entries[i].Name);
					writer.WriteLine("{");
					WritePattern(entries, writer, i, 4, null);
					writer.WriteLine("}");
				}
			}
			if (!flag)
			{
				writer.WriteLine("No Explorer file replacement patterns detected in the last 3 hours.");
			}
		}

		private static void DetectCopyReplacement(List<Win32Api.UsnEntry> entries, StreamWriter writer)
		{
			string[][] pattern = new string[5][]
			{
				new string[2] { "Data truncation", "Security change" },
				new string[3] { "Data extend", "Data truncation", "Security change" },
				new string[4] { "Data overwrite", "Data extend", "Data truncation", "Security change" },
				new string[5] { "Data overwrite", "Data extend", "Data truncation", "Security change", "Basic info change" },
				new string[6] { "Data overwrite", "Data extend", "Data truncation", "Security change", "Basic info change", "Close" }
			};
			string[][] pattern2 = new string[5][]
			{
				new string[1] { "Data truncation" },
				new string[2] { "Data extend", "Data truncation" },
				new string[3] { "Data overwrite", "Data extend", "Data truncation" },
				new string[4] { "Data overwrite", "Data extend", "Data truncation", "Basic info change" },
				new string[5] { "Data overwrite", "Data extend", "Data truncation", "Basic info change", "Close" }
			};
			bool flag = false;
			for (int i = 0; i <= entries.Count - 5; i++)
			{
				if (AllSameName(entries, i, 5))
				{
					List<string> reasons = (from e in entries.GetRange(i, 5)
						select GetReasonText(e.Reason)).ToList();
					if (CheckPattern(reasons, pattern) || CheckPattern(reasons, pattern2))
					{
						flag = true;
						writer.WriteLine("Copy replacement found in file: " + entries[i].Name);
						writer.WriteLine("{");
						WritePattern(entries, writer, i, 5, null);
						writer.WriteLine("}");
					}
				}
			}
			if (!flag)
			{
				writer.WriteLine("No Copy file replacement patterns detected in the last 3 hours.");
			}
		}

		private static void DetectDeleteEntries(List<Win32Api.UsnEntry> entries, StreamWriter writer)
		{
			string[][] pattern = new string[1][] { new string[2] { "File delete", "Close" } };
			bool flag = false;
			for (int i = 0; i < entries.Count; i++)
			{
				string reasonText = GetReasonText(entries[i].Reason);
				if (CheckPattern(new List<string> { reasonText }, pattern))
				{
					flag = true;
					writer.WriteLine("Delete pattern found in file: " + entries[i].Name);
					writer.WriteLine("{");
					WritePattern(entries, writer, i, 1, null);
					writer.WriteLine("}");
				}
			}
			if (!flag)
			{
				writer.WriteLine("No Delete patterns found.");
			}
		}

		private static bool CheckPattern(List<string> reasons, string[][] pattern)
		{
			if (reasons.Count != pattern.Length)
			{
				return false;
			}
			int i;
			for (i = 0; i < pattern.Length; i++)
			{
				if (!pattern[i].All((string term) => reasons[i].Contains(term)))
				{
					return false;
				}
			}
			return true;
		}

		private static bool AllSameName(List<Win32Api.UsnEntry> entries, int startIndex, int count)
		{
			string name = entries[startIndex].Name;
			for (int i = 1; i < count; i++)
			{
				if (!string.Equals(entries[startIndex + i].Name, name, StringComparison.OrdinalIgnoreCase))
				{
					return false;
				}
			}
			return true;
		}

		private static void WritePattern(List<Win32Api.UsnEntry> entries, StreamWriter writer, int startIndex, int length, string header)
		{
			for (int i = 0; i < length; i++)
			{
				Win32Api.UsnEntry usnEntry = entries[startIndex + i];
				DateTime dateTime = DateTime.FromFileTime(usnEntry.TimeStamp);
				string reasonText = GetReasonText(usnEntry.Reason);
				writer.WriteLine(string.Format("USN: {0}", usnEntry.TimeStamp));
				writer.WriteLine("name: " + usnEntry.Name);
				writer.WriteLine(string.Format("time: {0:dd/MM/yyyy HH:mm:ss}", dateTime));
				writer.WriteLine("reason: " + reasonText);
				writer.WriteLine();
			}
		}

		private static string GetReasonText(uint reason)
		{
			List<string> list = new List<string>();
			if ((reason & 1) != 0)
			{
				list.Add("Data overwrite");
			}
			if ((reason & 2) != 0)
			{
				list.Add("Data extend");
			}
			if ((reason & 4) != 0)
			{
				list.Add("Data truncation");
			}
			if ((reason & 0x10) != 0)
			{
				list.Add("Named data overwrite");
			}
			if ((reason & 0x20) != 0)
			{
				list.Add("Named data extend");
			}
			if ((reason & 0x40) != 0)
			{
				list.Add("Named data truncation");
			}
			if ((reason & 0x100) != 0)
			{
				list.Add("File create");
			}
			if ((reason & 0x200) != 0)
			{
				list.Add("File delete");
			}
			if ((reason & 0x400) != 0)
			{
				list.Add("Extended attribute change");
			}
			if ((reason & 0x800) != 0)
			{
				list.Add("Security change");
			}
			if ((reason & 0x1000) != 0)
			{
				list.Add("Rename: old name");
			}
			if ((reason & 0x2000) != 0)
			{
				list.Add("Rename: new name");
			}
			if ((reason & 0x4000) != 0)
			{
				list.Add("Indexable change");
			}
			if ((reason & 0x8000) != 0)
			{
				list.Add("Basic info change");
			}
			if ((reason & 0x10000) != 0)
			{
				list.Add("Hard link change");
			}
			if ((reason & 0x20000) != 0)
			{
				list.Add("Compression change");
			}
			if ((reason & 0x40000) != 0)
			{
				list.Add("Encryption change");
			}
			if ((reason & 0x80000) != 0)
			{
				list.Add("Object ID change");
			}
			if ((reason & 0x100000) != 0)
			{
				list.Add("Reparse point change");
			}
			if ((reason & 0x200000) != 0)
			{
				list.Add("Stream change");
			}
			if ((reason & 0x80000000u) != 0)
			{
				list.Add("Close");
			}
			return string.Join(" | ", list);
		}
	}
}
