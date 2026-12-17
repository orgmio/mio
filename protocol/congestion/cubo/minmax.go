package cubo

type minmaxSample struct {
	t uint32
	v uint32
}

type minmax struct {
	s [3]minmaxSample
}

func (m *minmax) get() uint32 { return m.s[0].v }

func (m *minmax) reset(t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	m.s[2], m.s[1], m.s[0] = val, val, val
	return m.s[0].v
}

func (m *minmax) subwinUpdate(win uint32, val minmaxSample) uint32 {
	dt := val.t - m.s[0].t
	if dt > win {
		m.s[0] = m.s[1]
		m.s[1] = m.s[2]
		m.s[2] = val
		if val.t-m.s[0].t > win {
			m.s[0] = m.s[1]
			m.s[1] = m.s[2]
			m.s[2] = val
		}
	} else if m.s[1].t == m.s[0].t && dt > win/4 {
		m.s[2] = val
		m.s[1] = val
	} else if m.s[2].t == m.s[1].t && dt > win/2 {
		m.s[2] = val
	}
	return m.s[0].v
}

func (m *minmax) runningMax(win, t, meas uint32) uint32 {
	val := minmaxSample{t: t, v: meas}
	if val.v >= m.s[0].v || t-m.s[2].t > win {
		return m.reset(t, meas)
	}
	if val.v >= m.s[1].v {
		m.s[2] = val
		m.s[1] = val
	} else if val.v >= m.s[2].v {
		m.s[2] = val
	}
	return m.subwinUpdate(win, val)
}
