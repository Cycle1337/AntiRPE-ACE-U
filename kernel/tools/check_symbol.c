/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

struct elf_file {
	void *data;
	size_t size;
	Elf64_Ehdr *ehdr;
	Elf64_Shdr *shdr;
	const char *shstrtab;
};

static int open_elf(const char *path, struct elf_file *elf)
{
	int fd = open(path, O_RDONLY);
	struct stat st;

	if (fd < 0) {
		fprintf(stderr, "Error: cannot open %s\n", path);
		return -1;
	}
	if (fstat(fd, &st) < 0) {
		fprintf(stderr, "Error: cannot stat %s\n", path);
		close(fd);
		return -1;
	}
	elf->size = (size_t)st.st_size;
	elf->data = mmap(NULL, elf->size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (elf->data == MAP_FAILED) {
		fprintf(stderr, "Error: cannot mmap %s\n", path);
		return -1;
	}
	elf->ehdr = (Elf64_Ehdr *)elf->data;
	if (memcmp(elf->ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
	    elf->ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Error: %s is not a valid 64-bit ELF\n", path);
		munmap(elf->data, elf->size);
		return -1;
	}
	elf->shdr = (Elf64_Shdr *)((const char *)elf->data + elf->ehdr->e_shoff);
	elf->shstrtab = (const char *)elf->data + elf->shdr[elf->ehdr->e_shstrndx].sh_offset;
	return 0;
}

static void close_elf(struct elf_file *elf)
{
	munmap(elf->data, elf->size);
}

static Elf64_Shdr *find_symtab(const struct elf_file *elf)
{
	for (int i = 0; i < elf->ehdr->e_shnum; i++) {
		if (elf->shdr[i].sh_type == SHT_SYMTAB)
			return &elf->shdr[i];
	}
	return NULL;
}

static Elf64_Shdr *find_section(const struct elf_file *elf, const char *name)
{
	for (int i = 0; i < elf->ehdr->e_shnum; i++) {
		const char *sname = elf->shstrtab + elf->shdr[i].sh_name;

		if (strcmp(sname, name) == 0)
			return &elf->shdr[i];
	}
	return NULL;
}

static Elf64_Sym *find_symbol(const struct elf_file *elf, const char *name,
			      const Elf64_Shdr *symtab, const char *strtab)
{
	Elf64_Sym *syms = (Elf64_Sym *)((const char *)elf->data + symtab->sh_offset);
	size_t count = symtab->sh_size / sizeof(Elf64_Sym);

	for (size_t i = 0; i < count; i++) {
		if (strcmp(strtab + syms[i].st_name, name) == 0)
			return &syms[i];
	}
	return NULL;
}

int main(int argc, char *argv[])
{
	struct elf_file ko, vmlinux;
	Elf64_Shdr *ko_symtab, *vm_symtab, *ver_sec;
	const char *ko_strtab, *vm_strtab;
	Elf64_Sym *ko_syms;
	size_t ko_count;
	int err = 0;

	if (argc != 3) {
		fprintf(stderr, "Usage: %s <ko_elf> <vmlinux>\n", argv[0]);
		return 1;
	}
	if (open_elf(argv[1], &ko) < 0)
		return 1;
	if (open_elf(argv[2], &vmlinux) < 0) {
		close_elf(&ko);
		return 1;
	}

	ko_symtab = find_symtab(&ko);
	vm_symtab = find_symtab(&vmlinux);
	ver_sec = find_section(&ko, "__versions");

	if (!ko_symtab || !vm_symtab || !ver_sec) {
		fprintf(stderr, "Error: missing symtab or __versions section\n");
		err = 1;
		goto out;
	}
	if (ver_sec->sh_size != 0) {
		fprintf(stderr, "Error: __versions size must be 0 (got %llu)\n",
			(unsigned long long)ver_sec->sh_size);
		err = 1;
		goto out;
	}

	ko_strtab = (const char *)ko.data + ko.shdr[ko_symtab->sh_link].sh_offset;
	vm_strtab = (const char *)vmlinux.data + vmlinux.shdr[vm_symtab->sh_link].sh_offset;
	ko_syms = (Elf64_Sym *)((const char *)ko.data + ko_symtab->sh_offset);
	ko_count = ko_symtab->sh_size / sizeof(Elf64_Sym);

	for (size_t i = 0; i < ko_count; i++) {
		if (ko_syms[i].st_shndx == SHN_UNDEF && ko_syms[i].st_name != 0) {
			const char *name = ko_strtab + ko_syms[i].st_name;
			Elf64_Sym *sym = find_symbol(&vmlinux, name, vm_symtab, vm_strtab);

			if (!sym || sym->st_shndx == SHN_UNDEF) {
				fprintf(stderr, "Error: unresolved symbol '%s' in %s\n",
					name, argv[2]);
				err = 1;
			}
		}
	}

	if (!err)
		printf("OK: all undefined symbols resolved in %s and __versions=0\n", argv[2]);

out:
	close_elf(&ko);
	close_elf(&vmlinux);
	return err;
}
