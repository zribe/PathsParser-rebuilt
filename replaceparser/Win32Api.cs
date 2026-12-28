using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace Journal
{
	public class Win32Api
	{
		public enum GetLastErrorEnum
		{
			INVALID_HANDLE_VALUE = -1,
			ERROR_SUCCESS = 0,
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
			ERROR_JOURNAL_NOT_ACTIVE = 1179,
			ERROR_JOURNAL_ENTRY_DELETED = 1181,
			ERROR_INVALID_USER_BUFFER = 1784
		}

		public enum FILE_INFORMATION_CLASS
		{
			FileDirectoryInformation = 1,
			FileFullDirectoryInformation = 2,
			FileBothDirectoryInformation = 3,
			FileBasicInformation = 4,
			FileStandardInformation = 5,
			FileInternalInformation = 6,
			FileEaInformation = 7,
			FileAccessInformation = 8,
			FileNameInformation = 9,
			FileRenameInformation = 10,
			FileLinkInformation = 11,
			FileNamesInformation = 12,
			FileDispositionInformation = 13,
			FilePositionInformation = 14,
			FileFullEaInformation = 15,
			FileModeInformation = 16,
			FileAlignmentInformation = 17,
			FileAllInformation = 18,
			FileAllocationInformation = 19,
			FileEndOfFileInformation = 20,
			FileAlternateNameInformation = 21,
			FileStreamInformation = 22,
			FilePipeInformation = 23,
			FilePipeLocalInformation = 24,
			FilePipeRemoteInformation = 25,
			FileMailslotQueryInformation = 26,
			FileMailslotSetInformation = 27,
			FileCompressionInformation = 28,
			FileObjectIdInformation = 29,
			FileCompletionInformation = 30,
			FileMoveClusterInformation = 31,
			FileQuotaInformation = 32,
			FileReparsePointInformation = 33,
			FileNetworkOpenInformation = 34,
			FileAttributeTagInformation = 35,
			FileTrackingInformation = 36,
			FileIdBothDirectoryInformation = 37,
			FileIdFullDirectoryInformation = 38,
			FileValidDataLengthInformation = 39,
			FileShortNameInformation = 40,
			FileHardLinkInformation = 46
		}

		[StructLayout(LayoutKind.Sequential, Pack = 1)]
		public struct BY_HANDLE_FILE_INFORMATION
		{
			public uint FileAttributes;

			public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;

			public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;

			public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;

			public uint VolumeSerialNumber;

			public uint FileSizeHigh;

			public uint FileSizeLow;

			public uint NumberOfLinks;

			public uint FileIndexHigh;

			public uint FileIndexLow;
		}

		[StructLayout(LayoutKind.Sequential, Pack = 1)]
		public struct USN_JOURNAL_DATA
		{
			public ulong UsnJournalID;

			public long FirstUsn;

			public long NextUsn;

			public long LowestValidUsn;

			public long MaxUsn;

			public ulong MaximumSize;

			public ulong AllocationDelta;
		}

		public class UsnEntry
		{
			private const int USN_LENGTH = 8;

			private const int LARGE_INTEGER = 8;

			private const int DWORDLONG = 8;

			private const int DWORD = 4;

			private const int WORD = 2;

			private const int REC_OFFSET = 0;

			private const int MAJV_OFFSET = 4;

			private const int MINV_OFFSET = 6;

			private const int FR_OFFSET = 8;

			private const int PFR_OFFSET = 16;

			private const int USN_OFFSET = 24;

			private const int TIME_OFFSET = 32;

			private const int REASON_OFFSET = 40;

			private const int SRCINFO_OFFSET = 44;

			private const int SECID_OFFSET = 48;

			private const int FA_OFFSET = 52;

			private const int FNL_OFFSET = 56;

			private const int FNO_OFFSET = 58;

			[CompilerGenerated]
			private readonly uint _003CRecordLength_003Ek__BackingField;

			[CompilerGenerated]
			private readonly short _003CMajorVersion_003Ek__BackingField;

			[CompilerGenerated]
			private readonly short _003CMinorVersion_003Ek__BackingField;

			[CompilerGenerated]
			private readonly ulong _003CFileReferenceNumber_003Ek__BackingField;

			[CompilerGenerated]
			private readonly ulong _003CParentFileReferenceNumber_003Ek__BackingField;

			[CompilerGenerated]
			private readonly long _003CUSN_003Ek__BackingField;

			[CompilerGenerated]
			private readonly long _003CTimeStamp_003Ek__BackingField;

			[CompilerGenerated]
			private readonly uint _003CReason_003Ek__BackingField;

			[CompilerGenerated]
			private readonly uint _003CSourceInfo_003Ek__BackingField;

			[CompilerGenerated]
			private readonly uint _003CSecurityId_003Ek__BackingField;

			[CompilerGenerated]
			private readonly uint _003CFileAttributes_003Ek__BackingField;

			[CompilerGenerated]
			private readonly string _003CName_003Ek__BackingField;

			public uint RecordLength
			{
				[CompilerGenerated]
				get
				{
					return _003CRecordLength_003Ek__BackingField;
				}
			}

			public short MajorVersion
			{
				[CompilerGenerated]
				get
				{
					return _003CMajorVersion_003Ek__BackingField;
				}
			}

			public short MinorVersion
			{
				[CompilerGenerated]
				get
				{
					return _003CMinorVersion_003Ek__BackingField;
				}
			}

			public ulong FileReferenceNumber
			{
				[CompilerGenerated]
				get
				{
					return _003CFileReferenceNumber_003Ek__BackingField;
				}
			}

			public ulong ParentFileReferenceNumber
			{
				[CompilerGenerated]
				get
				{
					return _003CParentFileReferenceNumber_003Ek__BackingField;
				}
			}

			public long USN
			{
				[CompilerGenerated]
				get
				{
					return _003CUSN_003Ek__BackingField;
				}
			}

			public long TimeStamp
			{
				[CompilerGenerated]
				get
				{
					return _003CTimeStamp_003Ek__BackingField;
				}
			}

			public uint Reason
			{
				[CompilerGenerated]
				get
				{
					return _003CReason_003Ek__BackingField;
				}
			}

			public uint SourceInfo
			{
				[CompilerGenerated]
				get
				{
					return _003CSourceInfo_003Ek__BackingField;
				}
			}

			public uint SecurityId
			{
				[CompilerGenerated]
				get
				{
					return _003CSecurityId_003Ek__BackingField;
				}
			}

			public uint FileAttributes
			{
				[CompilerGenerated]
				get
				{
					return _003CFileAttributes_003Ek__BackingField;
				}
			}

			public string Name
			{
				[CompilerGenerated]
				get
				{
					return _003CName_003Ek__BackingField;
				}
			}

			public bool IsFolder
			{
				get
				{
					bool result = false;
					if ((FileAttributes & 0x10) != 0)
					{
						result = true;
					}
					return result;
				}
			}

			public bool IsFile
			{
				get
				{
					bool result = false;
					if ((FileAttributes & 0x10) == 0)
					{
						result = true;
					}
					return result;
				}
			}

			public UsnEntry(IntPtr ptrToUsnRecord)
			{
				_003CRecordLength_003Ek__BackingField = (uint)Marshal.ReadInt32(ptrToUsnRecord);
				_003CMajorVersion_003Ek__BackingField = Marshal.ReadInt16(ptrToUsnRecord, 4);
				_003CMinorVersion_003Ek__BackingField = Marshal.ReadInt16(ptrToUsnRecord, 6);
				_003CFileReferenceNumber_003Ek__BackingField = (ulong)Marshal.ReadInt64(ptrToUsnRecord, 8);
				_003CParentFileReferenceNumber_003Ek__BackingField = (ulong)Marshal.ReadInt64(ptrToUsnRecord, 16);
				_003CUSN_003Ek__BackingField = Marshal.ReadInt64(ptrToUsnRecord, 24);
				_003CTimeStamp_003Ek__BackingField = Marshal.ReadInt64(ptrToUsnRecord, 32);
				_003CReason_003Ek__BackingField = (uint)Marshal.ReadInt32(ptrToUsnRecord, 40);
				_003CSourceInfo_003Ek__BackingField = (uint)Marshal.ReadInt32(ptrToUsnRecord, 44);
				_003CSecurityId_003Ek__BackingField = (uint)Marshal.ReadInt32(ptrToUsnRecord, 48);
				_003CFileAttributes_003Ek__BackingField = (uint)Marshal.ReadInt32(ptrToUsnRecord, 52);
				short num = Marshal.ReadInt16(ptrToUsnRecord, 56);
				short num2 = Marshal.ReadInt16(ptrToUsnRecord, 58);
				_003CName_003Ek__BackingField = Marshal.PtrToStringUni(new IntPtr(ptrToUsnRecord.ToInt32() + num2), num / 2);
			}

			public override string ToString()
			{
				return Name;
			}
		}

		[StructLayout(LayoutKind.Sequential, Pack = 1)]
		public struct READ_USN_JOURNAL_DATA
		{
			public long StartUsn;

			public uint ReasonMask;

			public uint ReturnOnlyOnClose;

			public ulong Timeout;

			public ulong bytesToWaitFor;

			public ulong UsnJournalId;
		}

		[StructLayout(LayoutKind.Sequential, Pack = 1)]
		public struct IO_STATUS_BLOCK
		{
			public uint status;

			public ulong information;
		}

		[StructLayout(LayoutKind.Sequential, Pack = 1)]
		public struct OBJECT_ATTRIBUTES
		{
			public int Length;

			public IntPtr RootDirectory;

			public IntPtr ObjectName;

			public int Attributes;

			public int SecurityDescriptor;

			public int SecurityQualityOfService;
		}

		[StructLayout(LayoutKind.Sequential, Pack = 1)]
		public struct UNICODE_STRING
		{
			public short Length;

			public short MaximumLength;

			public IntPtr Buffer;
		}

		public const int INVALID_HANDLE_VALUE = -1;

		public const uint GENERIC_READ = 2147483648u;

		public const uint GENERIC_WRITE = 1073741824u;

		public const uint FILE_SHARE_READ = 1u;

		public const uint FILE_SHARE_WRITE = 2u;

		public const uint FILE_ATTRIBUTE_DIRECTORY = 16u;

		public const uint CREATE_NEW = 1u;

		public const uint CREATE_ALWAYS = 2u;

		public const uint OPEN_EXISTING = 3u;

		public const uint OPEN_ALWAYS = 4u;

		public const uint TRUNCATE_EXISTING = 5u;

		public const uint FILE_ATTRIBUTE_NORMAL = 128u;

		public const uint FILE_FLAG_BACKUP_SEMANTICS = 33554432u;

		public const uint FileNameInformationClass = 9u;

		public const uint FILE_OPEN_FOR_BACKUP_INTENT = 16384u;

		public const uint FILE_OPEN_BY_FILE_ID = 8192u;

		public const uint FILE_OPEN = 1u;

		public const uint OBJ_CASE_INSENSITIVE = 64u;

		private const uint FILE_DEVICE_FILE_SYSTEM = 9u;

		private const uint METHOD_NEITHER = 3u;

		private const uint METHOD_BUFFERED = 0u;

		private const uint FILE_ANY_ACCESS = 0u;

		public const uint USN_REASON_DATA_OVERWRITE = 1u;

		public const uint USN_REASON_DATA_EXTEND = 2u;

		public const uint USN_REASON_DATA_TRUNCATION = 4u;

		public const uint USN_REASON_NAMED_DATA_OVERWRITE = 16u;

		public const uint USN_REASON_NAMED_DATA_EXTEND = 32u;

		public const uint USN_REASON_NAMED_DATA_TRUNCATION = 64u;

		public const uint USN_REASON_FILE_CREATE = 256u;

		public const uint USN_REASON_FILE_DELETE = 512u;

		public const uint USN_REASON_EA_CHANGE = 1024u;

		public const uint USN_REASON_SECURITY_CHANGE = 2048u;

		public const uint USN_REASON_RENAME_OLD_NAME = 4096u;

		public const uint USN_REASON_RENAME_NEW_NAME = 8192u;

		public const uint USN_REASON_INDEXABLE_CHANGE = 16384u;

		public const uint USN_REASON_BASIC_INFO_CHANGE = 32768u;

		public const uint USN_REASON_HARD_LINK_CHANGE = 65536u;

		public const uint USN_REASON_COMPRESSION_CHANGE = 131072u;

		public const uint USN_REASON_ENCRYPTION_CHANGE = 262144u;

		public const uint USN_REASON_OBJECT_ID_CHANGE = 524288u;

		public const uint USN_REASON_REPARSE_POINT_CHANGE = 1048576u;

		public const uint USN_REASON_STREAM_CHANGE = 2097152u;

		public const uint USN_REASON_CLOSE = 2147483648u;

		public static int GWL_EXSTYLE = -20;

		public static int WS_EX_LAYERED = 524288;

		public static int WS_EX_TRANSPARENT = 32;

		public const uint FSCTL_GET_OBJECT_ID = 589980u;

		public const uint FSCTL_ENUM_USN_DATA = 590003u;

		public const uint FSCTL_READ_USN_JOURNAL = 590011u;

		public const uint FSCTL_CREATE_USN_JOURNAL = 590055u;

		public const uint FSCTL_QUERY_USN_JOURNAL = 590068u;

		public const uint FSCTL_DELETE_USN_JOURNAL = 590072u;

		[DllImport("kernel32.dll", SetLastError = true)]
		public static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

		[DllImport("kernel32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool CloseHandle(IntPtr hObject);

		[DllImport("kernel32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

		[DllImport("kernel32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool DeleteFile(string fileName);

		[DllImport("kernel32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool ReadFile(IntPtr hFile, IntPtr lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool WriteFile(IntPtr hFile, IntPtr bytes, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, int overlapped);

		[DllImport("kernel32.dll", CharSet = CharSet.Auto, ExactSpelling = true, SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, int nInBufferSize, out USN_JOURNAL_DATA lpOutBuffer, int nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

		[DllImport("kernel32.dll", CharSet = CharSet.Auto, ExactSpelling = true, SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		public static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, int nInBufferSize, IntPtr lpOutBuffer, int nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

		[DllImport("kernel32.dll")]
		public static extern void ZeroMemory(IntPtr ptr, int size);

		[DllImport("ntdll.dll", ExactSpelling = true, SetLastError = true)]
		public static extern int NtCreateFile(ref IntPtr handle, FileAccess access, ref OBJECT_ATTRIBUTES objectAttributes, ref IO_STATUS_BLOCK ioStatus, ref long allocSize, uint fileAttributes, FileShare share, uint createDisposition, uint createOptions, IntPtr eaBuffer, uint eaLength);

		[DllImport("ntdll.dll", ExactSpelling = true, SetLastError = true)]
		public static extern int NtQueryInformationFile(IntPtr fileHandle, ref IO_STATUS_BLOCK IoStatusBlock, IntPtr pInfoBlock, uint length, FILE_INFORMATION_CLASS fileInformation);
	}
}
