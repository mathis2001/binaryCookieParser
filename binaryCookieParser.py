import sys
import io
from struct import unpack
from time import strftime, gmtime

if len(sys.argv) != 2:
    print("\nUsage: python BinaryCookieReader.py [Full path to Cookies.binarycookies file]")
    print("Example: python BinaryCookieReader.py C:\\Cookies.binarycookies")
    sys.exit(0)

FilePath = sys.argv[1]

try:
    binary_file = open(FilePath, 'rb')
except IOError:
    print('File Not Found: ' + FilePath)
    sys.exit(0)

file_header = binary_file.read(4)  # File Magic String: cook

if file_header != b'cook':
    print("Not a Cookies.binarycookies file")
    sys.exit(0)

num_pages = unpack('>i', binary_file.read(4))[0]  # Number of pages in the binary file: 4 bytes

page_sizes = []
for _ in range(num_pages):
    page_sizes.append(unpack('>i', binary_file.read(4))[0])  # Each page size: 4 bytes * number of pages

pages = []
for ps in page_sizes:
    pages.append(binary_file.read(ps))  # Read each page

print("#*************************************************************************#")
print("# BinaryCookieReader: developed by Satishb3: http://www.securitylearn.net #")
print("#*************************************************************************#")

for page in pages:
    page = io.BytesIO(page)
    page.read(4)  # Page header: 4 bytes (Always 00000100)
    num_cookies = unpack('<i', page.read(4))[0]  # Number of cookies in this page

    cookie_offsets = []
    for _ in range(num_cookies):
        cookie_offsets.append(unpack('<i', page.read(4))[0])

    page.read(4)  # End of page header (Always 00000000)

    for offset in cookie_offsets:
        page.seek(offset)
        cookiesize = unpack('<i', page.read(4))[0]
        cookie = io.BytesIO(page.read(cookiesize))

        cookie.read(4)  # unknown
        flags = unpack('<i', cookie.read(4))[0]

        cookie_flags = {
            0: '',
            1: 'Secure',
            4: 'HttpOnly',
            5: 'Secure; HttpOnly'
        }.get(flags, 'Unknown')

        cookie.read(4)  # unknown

        urloffset = unpack('<i', cookie.read(4))[0]
        nameoffset = unpack('<i', cookie.read(4))[0]
        pathoffset = unpack('<i', cookie.read(4))[0]
        valueoffset = unpack('<i', cookie.read(4))[0]

        cookie.read(8)  # end of cookie

        expiry_date_epoch = unpack('<d', cookie.read(8))[0] + 978307200
        expiry_date = strftime("%a, %d %b %Y", gmtime(expiry_date_epoch))

        create_date_epoch = unpack('<d', cookie.read(8))[0] + 978307200
        create_date = strftime("%a, %d %b %Y", gmtime(create_date_epoch))

        # Read URL
        cookie.seek(urloffset - 4)
        url = b""
        while True:
            b = cookie.read(1)
            if b == b'\x00' or not b:
                break
            url += b
        url = url.decode('utf-8', errors='replace')

        # Read Name
        cookie.seek(nameoffset - 4)
        name = b""
        while True:
            b = cookie.read(1)
            if b == b'\x00' or not b:
                break
            name += b
        name = name.decode('utf-8', errors='replace')

        # Read Path
        cookie.seek(pathoffset - 4)
        path = b""
        while True:
            b = cookie.read(1)
            if b == b'\x00' or not b:
                break
            path += b
        path = path.decode('utf-8', errors='replace')

        # Read Value
        cookie.seek(valueoffset - 4)
        value = b""
        while True:
            b = cookie.read(1)
            if b == b'\x00' or not b:
                break
            value += b
        value = value.decode('utf-8', errors='replace')

        print(f'Cookie : {name}={value}; domain={url}; path={path}; expires={expiry_date}; {cookie_flags}')

binary_file.close()
