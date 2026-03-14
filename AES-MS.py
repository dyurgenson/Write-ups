from pwn import remote
import string

FLAG = b'THM{????????????}'

io = remote('10.112.135.21', 1337)

io.recvuntil('encryption rate (r) (an integer from 1 to 15): ')
io.sendline('1')
io.recvuntil('>>> ')
io.sendline('1')
enc = bytes.fromhex(io.recvline().decode().split(':')[1])

alp = '0123456789abcdef}'

known = [b'THM{']

for i in range(len(known[0]), len(FLAG)):
    sz = len(known)
    if i == len(FLAG) - 1:
        ch = b'}'
        for j in range(sz):
            for _ in range(119):
                io.recvuntil('>>> ')
                io.sendline('2')
                io.recvuntil('Your message (in hex): ')
                io.sendline('00')
                io.recvline()
            io.recvuntil('>>> ')
            io.sendline('2')
            io.recvuntil('Your message (in hex): ')
            io.sendline((known[j] + ch).hex())
            pos = bytes.fromhex(io.recvline().decode().split(':')[1])
            if pos[:(i+1)] == enc[:(i+1)]:
                known.append(known[j] + ch)
    else:
        for a in alp:
            ch = a.encode()
            for j in range(sz):
                for _ in range(119):
                    io.recvuntil('>>> ')
                    io.sendline('2')
                    io.recvuntil('Your message (in hex): ')
                    io.sendline('00')
                    io.recvline()
                io.recvuntil('>>> ')
                io.sendline('2')
                io.recvuntil('Your message (in hex): ')
                io.sendline((known[j] + ch).hex())
                pos = bytes.fromhex(io.recvline().decode().split(':')[1])
                if pos[:(i+1)] == enc[:(i+1)]:
                    known.append(known[j] + ch)
    known = known[sz:]
    print("In process...", known[0])

print("Flag:", known[0].decode())