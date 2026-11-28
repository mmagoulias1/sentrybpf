#define _POSIX_C_SOURCE 199309L

#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
	struct timespec start, now;
	unsigned long ops = 0;
	double elapsed;

	if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		return 1;

	for (;;) {
		int fd = open("/etc/hostname", O_RDONLY);
		if (fd >= 0)
			close(fd);
		ops++;
		if ((ops & 0x3ff) != 0)
			continue;
		if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
			return 1;
		elapsed = (double)(now.tv_sec - start.tv_sec) +
			  (double)(now.tv_nsec - start.tv_nsec) / 1000000000.0;
		if (elapsed >= 10.0) {
			printf("ops=%lu\n", ops);
			printf("seconds=%.6f\n", elapsed);
			return 0;
		}
	}
}
