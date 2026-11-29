from saes import SimplifiedAES
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.strxor import strxor
from Cryptodome.Util.Padding import pad, unpad
from math import ceil

class SAES_CBC:
    '''
    This class should implement CBC mode of encryption/decryption for the Simplified AES cipher (saes.py)

    Attributes:
        key (bytes): key for encryption/decryption (must be 2 bytes long)
        iv (bytes): initialisation vector (must be 2 bytes long)
        block_cipher (SimplifiedAES): an instance of the SimplifiedAES cipher class using key
    '''
    def __init__(self, key : bytes, iv : bytes = None) -> None:
        self.blocksize=2
        if len(key) == self.blocksize:
            self.key = key
        else:
            raise ValueError('Key size must be equal to Simplified AES blocksize (2 bytes)')
        if iv is None:
            self.iv = get_random_bytes(self.blocksize)
        else:
            if len(iv) == self.blocksize:
                self.iv = iv
            else:
                raise ValueError('Initialisation vector size must be equal to Simplified AES blocksize (2 bytes)')
        self.block_cipher = SimplifiedAES(self.key)

    def encrypt(self, plaintext: bytes) -> bytes:
        '''
        This function should implement CBC mode of encryption for ``self.block_cipher``

        Parameters:
            plaintext (bytes): plaintext to be encrypted
        Returns:
            bytes: the ciphertext
        '''
        #TODO: Your code should go here

        number_of_blocks = ceil( len(plaintext) / self.blocksize )
        blocks = []
        encrypted_blocks = []

        for i in range(number_of_blocks):
            start = i * self.blocksize
            blocks.append(plaintext[start : start + self.blocksize])

        n = len(blocks)

        initial_encrypted_block = self.block_cipher.encrypt( strxor(self.iv, blocks[0]) )
        encrypted_blocks.append(initial_encrypted_block)

        if n > 1:
            for i in range(1, n):
                encrypted_block = self.block_cipher.encrypt(strxor(encrypted_blocks[i - 1], blocks[i]))
                encrypted_blocks.append(encrypted_block)

        ciphertext = b''.join(encrypted_blocks)

        return ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        '''
        This function should implement CBC mode of decryption for ``self.block_cipher``

        Parameters:
            ciphertext (bytes): ciphertext to be decrypted
        Returns:
            bytes: the plaintext
        '''
        #TODO: Your code should go here
        number_of_blocks = ceil( len(ciphertext) / self.blocksize )
        encrypted_blocks = []

        for i in range(number_of_blocks):
            start = i * self.blocksize
            encrypted_blocks.append(ciphertext[start : start + self.blocksize])

        n = len(encrypted_blocks)

        first_decrypted_block = self.block_cipher.decrypt(encrypted_blocks[0])
        initial_decrypted_block = strxor(self.iv, first_decrypted_block)

        decrypted_blocks = [initial_decrypted_block]

        if n > 1:
            for i in range(1, n):
                decrypted_block = strxor(self.block_cipher.decrypt(encrypted_blocks[i]), encrypted_blocks[i - 1])
                decrypted_blocks.append(decrypted_block)

        plaintext = b''.join(decrypted_blocks)

        return plaintext

if __name__ == '__main__':
    key = get_random_bytes(2)
    print(key.hex())
    iv = get_random_bytes(2)
    print(iv.hex())
    saes_cbc = SAES_CBC(key,iv)
    plaintext = b'The quick brown fox jumps over the lazy dog'
    padded_plaintext = pad(plaintext, 2)
    print(padded_plaintext)
    ciphertext = saes_cbc.encrypt(padded_plaintext)
    print(ciphertext.hex())
    decrypted = saes_cbc.decrypt(ciphertext)
    print(decrypted)
    unpadded_decrypted = unpad(decrypted, 2)
    print(unpadded_decrypted)
