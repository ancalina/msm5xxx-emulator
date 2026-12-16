/* Offline address-only accelerator for the Python grid finder. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint16_t cell(const uint8_t *data, size_t at, int width)
{
    return width == 1 ? data[at] : (uint16_t)(data[at] | ((uint16_t)data[at + 1] << 8));
}

struct positions {
    size_t at[10][520];
    unsigned count[10];
};

static unsigned collect(const uint8_t *data, size_t low, size_t high,
                        int width, uint16_t first, struct positions *positions)
{
    size_t at;
    unsigned mask = 0;
    memset(positions->count, 0, sizeof(positions->count));
    for (at = low; at + (size_t)width <= high; ++at) {
        uint16_t value = cell(data, at, width);
        if (value >= first && (unsigned)(value - first) < 10) {
            unsigned digit = value - first;
            positions->at[digit][positions->count[digit]++] = at;
            mask |= 1u << digit;
        }
    }
    return mask;
}

static void scan_anchor(size_t size, size_t at, int width,
                        size_t low, size_t high, uint8_t *seen,
                        const struct positions *positions)
{
    int rows, cols, major, stride, index, digit;
    for (rows = 4; rows <= 8; ++rows) {
        for (cols = 3; cols <= 8; ++cols) {
            for (major = 0; major < 2; ++major) {
                int outer = major ? cols : rows;
                int inner = major ? rows : cols;
                /* shortcut: padding is at most eight cells; widen for a proved larger stride. */
                for (stride = inner * width; stride <= (inner + 8) * width; ++stride) {
                    size_t span = (size_t)(outer - 1) * stride + inner * width;
                    for (index = 0; index < outer * inner; ++index) {
                        size_t offset = (size_t)(index / inner) * stride + (index % inner) * width;
                        size_t start;
                        if (at < offset) {
                            continue;
                        }
                        start = at - offset;
                        if (start < low || start >= high || span > size - start || seen[start]) {
                            continue;
                        }
                        for (digit = 0; digit < 10; ++digit) {
                            unsigned k, left = 0, right = positions->count[digit];
                            int found = 0;
                            while (left < right) {
                                unsigned middle = left + (right - left) / 2;
                                if (positions->at[digit][middle] < start) {
                                    left = middle + 1;
                                } else {
                                    right = middle;
                                }
                            }
                            for (k = left; k < positions->count[digit]; ++k) {
                                size_t pos = positions->at[digit][k];
                                size_t delta, within;
                                if (pos - start >= span) {
                                    break;
                                }
                                delta = pos - start;
                                within = delta % stride;
                                if (delta / stride < (size_t)outer && within < (size_t)(inner * width)
                                        && within % width == 0) {
                                    found = 1;
                                    break;
                                }
                            }
                            if (!found) {
                                break;
                            }
                        }
                        if (digit == 10) {
                            seen[start] = 1;
                        }
                    }
                }
            }
        }
    }
}

/* mode 0: byte ASCII, 1: halfword ASCII, 2: consecutive halfwords. */
int key_grid_addresses(const uint8_t *data, size_t size, int mode, uint8_t *seen)
{
    size_t at;
    int width;
    if (!data || !seen || mode < 0 || mode > 2) {
        return -1;
    }
    width = mode == 0 ? 1 : 2;
    if (mode < 2) {
        for (at = 0; at + (size_t)width <= size; ++at) {
            size_t low, high;
            struct positions positions;
            if (cell(data, at, width) != 0x30) {
                continue;
            }
            low = at > (size_t)(128 * width) ? at - 128 * width : 0;
            high = size - at > (size_t)(129 * width) ? at + 129 * width : size;
            if (collect(data, low, high, width, 0x30, &positions) == 0x3ff) {
                scan_anchor(size, at, width, 0, size, seen, &positions);
            }
        }
    } else {
        uint8_t present[65536];
        uint8_t visited[65536];
        size_t block;
        for (block = 0; block < size; block += 128) {
            size_t end = size - block > 384 ? block + 384 : size;
            size_t high = size - block > 128 ? block + 128 : size;
            size_t pos;
            memset(present, 0, sizeof(present));
            memset(visited, 0, sizeof(visited));
            for (pos = block; pos + 1 < end; ++pos) {
                present[cell(data, pos, 2)] = 1;
            }
            for (pos = block; pos + 1 < end; ++pos) {
                uint16_t first = cell(data, pos, 2);
                int digit;
                if (visited[first] || first == 0x30 || first > 0xfff6) {
                    continue;
                }
                visited[first] = 1;
                for (digit = 1; digit < 10 && present[first + digit]; ++digit) {
                }
                if (digit == 10) {
                    size_t anchor;
                    struct positions positions;
                    collect(data, block, end, 2, first, &positions);
                    for (anchor = block; anchor + 1 < end; ++anchor) {
                        if (cell(data, anchor, 2) == first) {
                            scan_anchor(size, anchor, 2, block, high, seen, &positions);
                        }
                    }
                }
            }
        }
    }
    return 0;
}
