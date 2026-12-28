using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace Journal
{
	public class NtfsUsnJournal : IDisposable
	{
		public enum UsnJournalReturnCode
		{
			INVALID_HANDLE_VALUE = -1,
			USN_JOURNAL_SUCCESS = 0,
			ERROR_INVALID_FUNCTION = 1,
			ERROR_FILE_NOT_FOUND = 2,
			ERROR_PATH_NOT_FOUND = 3,
			ERROR_TOO_MANY_OPEN_FILES = 4,
			ERROR_ACCESS_DENIED = 5,
			ERROR_INVALID_HANDLE = 6,
			ERROR_INVALID_DATA = 13,
			ERROR_HANDLE_EOF = 38,
			ERROR_NOT_SUPPORTED = 50,
			ERROR_INVALID_PARAMETER = 87,
			ERROR_JOURNAL_DELETE_IN_PROGRESS = 1178,
			USN_JOURNAL_NOT_ACTIVE = 1179,
			ERROR_JOURNAL_ENTRY_DELETED = 1181,
			ERROR_INVALID_USER_BUFFER = 1784,
			USN_JOURNAL_INVALID = 17001,
			VOLUME_NOT_NTFS = 17003,
			INVALID_FILE_REFERENCE_NUMBER = 17004,
			USN_JOURNAL_ERROR = 17005
		}

		private DriveInfo _driveInfo;

		private uint _volumeSerialNumber;

		private IntPtr _usnJournalRootHandle;

		private bool bNtfsVolume;

		public NtfsUsnJournal(DriveInfo driveInfo)
		{
			_driveInfo = driveInfo;
			bNtfsVolume = true;
			IntPtr rootHandle = IntPtr.Zero;
			UsnJournalReturnCode rootHandle2 = GetRootHandle(out rootHandle);
			if (rootHandle2 == UsnJournalReturnCode.USN_JOURNAL_SUCCESS)
			{
				_usnJournalRootHandle = rootHandle;
				rootHandle2 = GetVolumeSerialNumber(_driveInfo, out _volumeSerialNumber);
				if (rootHandle2 != UsnJournalReturnCode.USN_JOURNAL_SUCCESS)
				{
					throw new Win32Exception((int)rootHandle2);
				}
				return;
			}
			throw new Win32Exception((int)rootHandle2);
		}

		public UsnJournalReturnCode GetUsnJournalState(ref Win32Api.USN_JOURNAL_DATA usnJournalState)
		{
			UsnJournalReturnCode result = UsnJournalReturnCode.VOLUME_NOT_NTFS;
			if (bNtfsVolume)
			{
				result = ((_usnJournalRootHandle.ToInt32() == -1) ? UsnJournalReturnCode.INVALID_HANDLE_VALUE : QueryUsnJournal(ref usnJournalState));
			}
			return result;
		}

		public UsnJournalReturnCode GetUsnJournalEntries(Win32Api.USN_JOURNAL_DATA previousUsnState, uint reasonMask, out List<Win32Api.UsnEntry> usnEntries, out Win32Api.USN_JOURNAL_DATA newUsnState)
		{
			DateTime now = DateTime.Now;
			usnEntries = new List<Win32Api.UsnEntry>();
			newUsnState = default(Win32Api.USN_JOURNAL_DATA);
			UsnJournalReturnCode usnJournalReturnCode = UsnJournalReturnCode.VOLUME_NOT_NTFS;
			if (bNtfsVolume)
			{
				if (_usnJournalRootHandle.ToInt32() != -1)
				{
					usnJournalReturnCode = QueryUsnJournal(ref newUsnState);
					if (usnJournalReturnCode == UsnJournalReturnCode.USN_JOURNAL_SUCCESS)
					{
						bool flag = true;
						int num = 131072;
						IntPtr intPtr = Marshal.AllocHGlobal(num);
						Win32Api.ZeroMemory(intPtr, num);
						uint lpBytesReturned = 0u;
						Win32Api.READ_USN_JOURNAL_DATA structure = new Win32Api.READ_USN_JOURNAL_DATA
						{
							StartUsn = previousUsnState.FirstUsn,
							ReasonMask = reasonMask,
							ReturnOnlyOnClose = 0u,
							Timeout = 0uL,
							bytesToWaitFor = 0uL,
							UsnJournalId = previousUsnState.UsnJournalID
						};
						int num2 = Marshal.SizeOf(structure);
						IntPtr intPtr2 = Marshal.AllocHGlobal(num2);
						Win32Api.ZeroMemory(intPtr2, num2);
						Marshal.StructureToPtr(structure, intPtr2, true);
						Win32Api.UsnEntry usnEntry = null;
						while (flag)
						{
							if (Win32Api.DeviceIoControl(_usnJournalRootHandle, 590011u, intPtr2, num2, intPtr, num, out lpBytesReturned, IntPtr.Zero))
							{
								IntPtr ptrToUsnRecord = new IntPtr(intPtr.ToInt32() + 8);
								while (lpBytesReturned > 60)
								{
									usnEntry = new Win32Api.UsnEntry(ptrToUsnRecord);
									if (usnEntry.USN >= newUsnState.NextUsn)
									{
										flag = false;
										break;
									}
									usnEntries.Add(usnEntry);
									ptrToUsnRecord = new IntPtr(ptrToUsnRecord.ToInt32() + usnEntry.RecordLength);
									lpBytesReturned -= usnEntry.RecordLength;
								}
								long num3 = Marshal.ReadInt64(intPtr, 0);
								if (num3 >= newUsnState.NextUsn)
								{
									break;
								}
								Marshal.WriteInt64(intPtr2, num3);
								continue;
							}
							Win32Api.GetLastErrorEnum lastWin32Error = (Win32Api.GetLastErrorEnum)Marshal.GetLastWin32Error();
							usnJournalReturnCode = ((lastWin32Error != Win32Api.GetLastErrorEnum.ERROR_HANDLE_EOF) ? ConvertWin32ErrorToUsnError(lastWin32Error) : UsnJournalReturnCode.USN_JOURNAL_SUCCESS);
							break;
						}
						Marshal.FreeHGlobal(intPtr2);
						Marshal.FreeHGlobal(intPtr);
					}
				}
				else
				{
					usnJournalReturnCode = UsnJournalReturnCode.INVALID_HANDLE_VALUE;
				}
			}
			return usnJournalReturnCode;
		}

		private UsnJournalReturnCode ConvertWin32ErrorToUsnError(Win32Api.GetLastErrorEnum Win32LastError)
		{
			switch (Win32LastError)
			{
			case Win32Api.GetLastErrorEnum.ERROR_JOURNAL_NOT_ACTIVE:
				return UsnJournalReturnCode.USN_JOURNAL_NOT_ACTIVE;
			case Win32Api.GetLastErrorEnum.ERROR_SUCCESS:
				return UsnJournalReturnCode.USN_JOURNAL_SUCCESS;
			case Win32Api.GetLastErrorEnum.ERROR_HANDLE_EOF:
				return UsnJournalReturnCode.ERROR_HANDLE_EOF;
			default:
				return UsnJournalReturnCode.USN_JOURNAL_ERROR;
			}
		}

		private UsnJournalReturnCode GetVolumeSerialNumber(DriveInfo driveInfo, out uint volumeSerialNumber)
		{
			volumeSerialNumber = 0u;
			UsnJournalReturnCode result = UsnJournalReturnCode.USN_JOURNAL_SUCCESS;
			IntPtr intPtr = Win32Api.CreateFile("\\\\.\\" + driveInfo.Name, 0u, 3u, IntPtr.Zero, 3u, 33554432u, IntPtr.Zero);
			if (intPtr.ToInt32() != -1)
			{
				Win32Api.BY_HANDLE_FILE_INFORMATION lpFileInformation = default(Win32Api.BY_HANDLE_FILE_INFORMATION);
				if (Win32Api.GetFileInformationByHandle(intPtr, out lpFileInformation))
				{
					uint fileIndexHigh = lpFileInformation.FileIndexHigh;
					volumeSerialNumber = lpFileInformation.VolumeSerialNumber;
				}
				else
				{
					result = (UsnJournalReturnCode)Marshal.GetLastWin32Error();
				}
				Win32Api.CloseHandle(intPtr);
			}
			else
			{
				result = (UsnJournalReturnCode)Marshal.GetLastWin32Error();
			}
			return result;
		}

		private UsnJournalReturnCode GetRootHandle(out IntPtr rootHandle)
		{
			UsnJournalReturnCode result = UsnJournalReturnCode.USN_JOURNAL_SUCCESS;
			rootHandle = IntPtr.Zero;
			string lpFileName = "\\\\.\\" + _driveInfo.Name.TrimEnd('\\');
			rootHandle = Win32Api.CreateFile(lpFileName, 3221225472u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
			if (rootHandle.ToInt32() == -1)
			{
				result = (UsnJournalReturnCode)Marshal.GetLastWin32Error();
			}
			return result;
		}

		private UsnJournalReturnCode QueryUsnJournal(ref Win32Api.USN_JOURNAL_DATA usnJournalState)
		{
			UsnJournalReturnCode result = UsnJournalReturnCode.USN_JOURNAL_SUCCESS;
			int nOutBufferSize = Marshal.SizeOf(usnJournalState);
			uint lpBytesReturned;
			if (!Win32Api.DeviceIoControl(_usnJournalRootHandle, 590068u, IntPtr.Zero, 0, out usnJournalState, nOutBufferSize, out lpBytesReturned, IntPtr.Zero))
			{
				Marshal.GetLastWin32Error();
				result = ConvertWin32ErrorToUsnError((Win32Api.GetLastErrorEnum)Marshal.GetLastWin32Error());
			}
			return result;
		}

		public void Dispose()
		{
			Win32Api.CloseHandle(_usnJournalRootHandle);
		}
	}
}
